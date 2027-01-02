/*
 * This file is part of the nqptp distribution (https://github.com/mikebrady/nqptp).
 * Copyright (c) 2021-2022 Mike Brady.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 2.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 *
 * Commercial licensing is also available.
 */
#include "nqptp.h"
#include "config.h"
#include "debug.h"
#include "general-utilities.h"
#include "nqptp-clock-sources.h"
#include "nqptp-control-socket.h"
#include "nqptp-message-handlers.h"
#include "nqptp-ptp-definitions.h"
#include "nqptp-utilities.h"

#ifdef CONFIG_USE_GIT_VERSION_STRING
#include "gitversion.h"
#endif

#include <arpa/inet.h> // inet_ntop
#include <stdio.h>     // fprint
#include <stdlib.h>    // malloc;
#include <string.h>    // memset

#include <errno.h>
#include <unistd.h> // close

#include <fcntl.h>      /* For O_* constants */
#include <sys/mman.h>   // for shared memory stuff
#include <sys/select.h> // for fd_set
#include <sys/stat.h>   // umask
#include <time.h>       // for timeval

#include <signal.h> // SIGTERM and stuff like that

#include <netdb.h>
#include <sys/socket.h>

#if defined(CONFIG_FOR_FREEBSD) || defined(CONFIG_FOR_OPENBSD) || defined(CONFIG_FOR_DARWIN)
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#ifdef CONFIG_FOR_OPENBSD
#include <sys/types.h>
#include <unistd.h>
#include <pwd.h>
#endif

#if defined(CONFIG_FOR_DARWIN) && defined(SO_TIMESTAMP_MONOTONIC) && defined(SCM_TIMESTAMP_MONOTONIC)
#include <mach/mach_time.h>
#define NQPTP_KERNEL_RX_STAMPS 1

// Returns the kernel's arrival stamp in ns on get_time_now()'s clock
// (CLOCK_UPTIME_RAW == mach_absolute_time), or 0 if there isn't a usable one.
static uint64_t kernel_rx_time(struct msghdr *m) {
  static mach_timebase_info_data_t tb;
  if (tb.denom == 0)
    mach_timebase_info(&tb);
  if (m->msg_flags & MSG_CTRUNC)
    return 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMP_MONOTONIC &&
        c->cmsg_len >= CMSG_LEN(sizeof(uint64_t))) {
      uint64_t ticks;
      memcpy(&ticks, CMSG_DATA(c), sizeof ticks);
      uint64_t t = ticks * tb.numer / tb.denom;
      return (t <= get_time_now()) ? t : 0; // a stamp can't be in the future
    }
  }
  return 0;
}
#endif

#ifndef FIELD_SIZEOF
#define FIELD_SIZEOF(t, f) (sizeof(((t *)0)->f))
#endif

// 8 samples per second

#define BUFLEN 4096 // Max length of buffer

sockets_open_bundle sockets_open_stuff;

typedef struct {
  uint64_t trigger_time;
  uint64_t (*task)(uint64_t nominal_call_time, void *private_data);
  void *private_data;
} timed_task_t;

#define TIMED_TASKS 1

timed_task_t timed_tasks[TIMED_TASKS];

/*
uint64_t sample_task(uint64_t call_time, __attribute__((unused)) void *private_data) {
  debug(1,"sample_task called.");
  uint64_t next_time = call_time;
  next_time = next_time + 1000000000;
  return next_time;
}
*/

int epoll_fd;

void goodbye(void) {
  // close any open sockets
  unsigned int i;
  for (i = 0; i < sockets_open_stuff.sockets_open; i++)
    close(sockets_open_stuff.sockets[i].number);

  // unmap and unlink every client's own shared memory interface. There is no
  // separate daemon-wide region any more -- a client that uses the default
  // name simply gets a client record called NQPTP_INTERFACE_NAME.
  control_socket_close(); // removes the clients that the control connections own
  delete_clients();

  if (epoll_fd != -1)
    close(epoll_fd);

  debug(1, "goodbye");
}

// The signal handlers only record that a signal arrived. Logging, exit() and the cleanup in
// goodbye() are not async-signal-safe, so they are done from the main loop instead.
static volatile sig_atomic_t termination_signal = 0;

void intHandler(__attribute__((unused)) int k) { termination_signal = SIGINT; }

void termHandler(__attribute__((unused)) int k) { termination_signal = SIGTERM; }

// when NQPTP started, for the sample time in the status reply
uint64_t nqptp_start_time = 0;

int main(int argc, char **argv) {
  nqptp_start_time = get_time_now();
#ifdef CONFIG_FOR_OPENBSD
  if (pledge("stdio rpath tmppath inet dns id", NULL) == -1) {
    die("pledge: %s", strerror(errno));
  }
#endif

  int debug_level = 0;
  int i;
  for (i = 1; i < argc; ++i) {
    if (argv[i][0] == '-') {
      if (strcmp(argv[i] + 1, "V") == 0) {
#ifdef CONFIG_USE_GIT_VERSION_STRING
        if (git_version_string[0] != '\0')
          fprintf(stdout, "Version: %s. Shared Memory Interface Version: smi%u.\n",
                  git_version_string, NQPTP_SHM_STRUCTURES_VERSION);
        else
#endif

          fprintf(stdout, "Version: %s. Shared Memory Interface Version: smi%u.\n", VERSION,
                  NQPTP_SHM_STRUCTURES_VERSION);
        exit(EXIT_SUCCESS);
      } else if (strcmp(argv[i] + 1, "vvv") == 0) {
        debug_level = 3;
      } else if (strcmp(argv[i] + 1, "vv") == 0) {
        debug_level = 2;
      } else if (strcmp(argv[i] + 1, "v") == 0) {
        debug_level = 1;
      } else if (strcmp(argv[i] + 1, "h") == 0) {
        fprintf(stdout, "    -V     print version,\n"
                        "    -v     verbose log,\n"
                        "    -vv    more verbose log,\n"
                        "    -vvv   very verbose log,\n"
                        "    -h     this help text.\n");
        exit(EXIT_SUCCESS);
      } else {
        fprintf(stdout, "%s -- unknown option. Program terminated.\n", argv[0]);
        exit(EXIT_FAILURE);
      }
    }
  }

  debug_init(debug_level, 0, 1, 1);

#ifdef CONFIG_USE_GIT_VERSION_STRING
  if (git_version_string[0] != '\0')
    debug(1, "Version: %s, smi%u. Clock ID: \"%" PRIx64 "\".", git_version_string,
          NQPTP_SHM_STRUCTURES_VERSION, get_self_clock_id());
  else
#endif
    debug(1, "Version: %s, smi%u. Clock ID: \"%" PRIx64 "\".", VERSION,
          NQPTP_SHM_STRUCTURES_VERSION, get_self_clock_id());

  // debug(1, "size of a clock entry is %u bytes.", sizeof(clock_source_private_data));
  atexit(goodbye);
  
  
  // try to set a real time scheduling policy with a priority of -6
  // but not on macOS
#ifndef CONFIG_FOR_DARWIN
  int policy = SCHED_FIFO;
  struct sched_param param;
  param.sched_priority = 5;
  int s = pthread_setschedparam(pthread_self(), policy, &param);
  if (s != 0)
    debug(1, "pthread_setschedparam failed:  %d -- \"%s\".", s, strerror(s));
#endif
 
  sockets_open_stuff.sockets_open = 0;

  // open PTP sockets
  open_sockets_at_port(NULL, 319, &sockets_open_stuff);
  open_sockets_at_port(NULL, 320, &sockets_open_stuff);

  epoll_fd = -1;

  // control-c (SIGINT) cleanly
  struct sigaction act;
  memset(&act, 0, sizeof(struct sigaction));
  act.sa_handler = intHandler;
  sigaction(SIGINT, &act, NULL);

  // terminate (SIGTERM)
  struct sigaction act2;
  memset(&act2, 0, sizeof(struct sigaction));
  act2.sa_handler = termHandler;
  sigaction(SIGTERM, &act2, NULL);

#ifdef CONFIG_FOR_OPENBSD
  // shm_open(3) prohibits sharing between different UIDs, so nqptp must run as
  // the same user shairport-sync does.
  struct passwd *pw;
  const char *shairport_user = "_shairport";
  pw = getpwnam(shairport_user);
  if (pw == NULL) {
    die("unknown user %s", shairport_user);
  }
  if (setgroups(1, &pw->pw_gid) == -1 ||
      setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) == -1 ||
      setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) == -1) {
    die("cannot drop privileges to %s", shairport_user);
  }

  if (pledge("stdio tmppath inet dns", NULL) == -1) {
    die("pledge: %s", strerror(errno));
  }
#endif

  // No shared memory interface is created here any more. Each client's SMI is
  // created on demand by get_client_id() when a client connects to the control
  // socket and names it in its HELLO.
  //
  // Note this also removes the "is another copy of nqptp running already?"
  // check that creating the fixed region used to provide; binding ports 319
  // and 320 above is now the only thing that detects a second daemon.

  ssize_t recv_len;

  char buf[BUFLEN];

  // a write to a connection that has gone must give an error, not a signal
  signal(SIGPIPE, SIG_IGN);

  // open the control socket, which is the only way to control NQPTP
  if (control_socket_open() != 0)
    die("can not open the control socket \"%s\"", NQPTP_CONTROL_SOCKET_PATH);

  // start the timed tasks
  uint64_t broadcasting_task(uint64_t call_time, void *private_data);

  timed_tasks[0].trigger_time = get_time_now() + 100000000; // start after 100 ms
  timed_tasks[0].private_data = NULL; // broadcasting_task walks every client itself
  timed_tasks[0].task = broadcasting_task;

  // now, get down to business
  if (sockets_open_stuff.sockets_open > 0) {

    while (1) {
      if (termination_signal != 0) {
        debug(1, "exit on %s", termination_signal == SIGINT ? "SIGINT" : "SIGTERM");
        exit(EXIT_SUCCESS);
      }
      fd_set readSockSet;
      struct timeval timeout;
      FD_ZERO(&readSockSet);
      int smax = -1;
      unsigned int s;
      for (s = 0; s < sockets_open_stuff.sockets_open; s++) {
        if (sockets_open_stuff.sockets[s].number > smax)
          smax = sockets_open_stuff.sockets[s].number;
        FD_SET(sockets_open_stuff.sockets[s].number, &readSockSet);
      }

      timeout.tv_sec = 0;
      timeout.tv_usec = 10000; // timeout after ten milliseconds
      int control_max = control_socket_add_to_set(&readSockSet);
      if (control_max > smax)
        smax = control_max;
      int retval = select(smax + 1, &readSockSet, NULL, NULL, &timeout);
      uint64_t reception_time = get_time_now(); // use this if other methods fail
      if (retval <= 0)
        FD_ZERO(&readSockSet); // nothing is ready, whatever select did to the set
      control_socket_service(&readSockSet, reception_time);
      if (retval > 0) {
        unsigned t;
        for (t = 0; t < sockets_open_stuff.sockets_open; t++) {
          int socket_number = sockets_open_stuff.sockets[t].number;
          if (FD_ISSET(socket_number, &readSockSet)) {

            SOCKADDR from_sock_addr;
            memset(&from_sock_addr, 0, sizeof(SOCKADDR));

            struct {
              struct cmsghdr cm;
              char control[512];
            } control;

            struct msghdr msg;
            struct iovec iov[1];
            memset(iov, 0, sizeof(iov));
            memset(&msg, 0, sizeof(msg));
            memset(&control, 0, sizeof(control));

            iov[0].iov_base = buf;
            iov[0].iov_len = BUFLEN;

            msg.msg_iov = iov;
            msg.msg_iovlen = 1;

            msg.msg_name = &from_sock_addr;
            msg.msg_namelen = sizeof(from_sock_addr);
            msg.msg_control = &control;
            msg.msg_controllen = sizeof(control);

            uint16_t receiver_port = 0;
            // int msgsize = recv(udpsocket_fd, &msg_buffer, 4, 0);
            uint64_t packet_time = reception_time; // if we can't do better...
            recv_len = recvmsg(socket_number, &msg, MSG_DONTWAIT);

            if (recv_len != -1) {
              // get the receiver port
              unsigned int jp;
              for (jp = 0; jp < sockets_open_stuff.sockets_open; jp++) {
                if (socket_number == sockets_open_stuff.sockets[jp].number)
                  receiver_port = sockets_open_stuff.sockets[jp].port;
              }
// This is for Darwin/macOS, which supplies the kernel reception time of a packet, and we use it instead of the lass-precise "reception time", which is really the time after the call thread has resumed having received the packet.
#ifdef NQPTP_KERNEL_RX_STAMPS
              if (receiver_port == 319 || receiver_port == 320) {
                uint64_t k = kernel_rx_time(&msg);
                if (k != 0) {
                  packet_time = k;
                  if ((int64_t)(reception_time - packet_time) > 150000)
                    debug(3, "actual packet reception time difference from so-called reception time: %g ms.", (int64_t)(reception_time - packet_time) * 1E-6);
                } else {
                  static int warned = 0;
                  if (!warned) {
                    warned = 1;
                    debug(1, "no kernel receive timestamp; using select() time.");
                  }
                }
              }
#endif
            }
            if (recv_len == -1) {
              if (errno == EAGAIN) {
                usleep(1000); // this can happen, it seems...
              } else {
                debug(1, "recvmsg() error %d", errno);
              }
              // check if it's a control port message before checking for the length of the
              // message.
            } else if (recv_len >= (ssize_t)sizeof(struct ptp_common_message_header)) {

              // check its credentials
              // the sending and receiving ports must be the same (i.e. 319 -> 319 or 320 -> 320)

              // initialise the connection info
              void *sender_addr = NULL;
              uint16_t sender_port = 0;

              sa_family_t connection_ip_family = from_sock_addr.SAFAMILY;

#ifdef AF_INET6
              if (connection_ip_family == AF_INET6) {
                struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&from_sock_addr;
                sender_addr = &(sa6->sin6_addr);
                sender_port = ntohs(sa6->sin6_port);
              }
#endif
              if (connection_ip_family == AF_INET) {
                struct sockaddr_in *sa4 = (struct sockaddr_in *)&from_sock_addr;
                sender_addr = &(sa4->sin_addr);
                sender_port = ntohs(sa4->sin_port);
              }

              if (sender_port == receiver_port) {

                char sender_string[256];
                memset(sender_string, 0, sizeof(sender_string));
                inet_ntop(connection_ip_family, sender_addr, sender_string, sizeof(sender_string));
                // One packet on the wire can be relevant to several clients: the
                // same sender may be in more than one client's timing peer
                // group. Offer it to every client that is monitoring this IP,
                // and let each keep its own smoothing state. A client that has
                // never heard of this IP is left completely untouched -- that
                // isolation is the point of the whole exercise.
                int client_id;
                for (client_id = 0; client_id < MAX_CLIENTS; client_id++) {
                  if (client_is_in_use(client_id) == 0)
                    continue;
                  clock_source_private_data *clocks_private = clients[client_id].clocks_private;
                  int the_clock = find_clock_source_record(sender_string, clocks_private);
                  if (the_clock != -1) {
                    clocks_private[the_clock].time_of_last_use =
                        packet_time; // for garbage collection
                    // debug_print_buffer(1, sender_string, buf, recv_len); 
                    // Messages are ignored if the client has said what the clock's identity should
                    // be, and they come from an address that carries neither it nor the identity
                    // of that clock's grandmaster.
                    uint64_t packet_clock_id = 0;
                    if (recv_len >= 28) {
                      packet_clock_id = nctohl((const uint8_t *)&buf[20]);
                      packet_clock_id = (packet_clock_id << 32) + nctohl((const uint8_t *)&buf[24]);
                    }
                    int clock_id_is_acceptable = packet_clock_id_is_acceptable(
                        client_id, clocks_private, the_clock, packet_clock_id, sender_string);
                    count_message(&clocks_private[the_clock], buf[0] & 0xF, clock_id_is_acceptable,
                                  packet_clock_id, buf, recv_len);
                    if (clock_id_is_acceptable == 0) {
                      // do nothing
                    } else if (is_timed_address(clocks_private, &clocks_private[the_clock],
                                                packet_clock_id) == 0) {
                      // not an address that is timed, so just note a Sync and do nothing else
                      if ((buf[0] & 0xF) == Sync)
                        note_sync(client_id, &clocks_private[the_clock]);
                    } else {
                      // the main address, or an address of the main clock or of its grandmaster.
                      // All are counted, but only the main address is timed.
                      switch (buf[0] & 0xF) {
                      case Announce:
                        handle_announce(buf, recv_len, &clocks_private[the_clock], packet_time);
                        break;
                      case Follow_Up:
                        // only the principal PTP port of the main address is timed
                        if ((clocks_private[the_clock].is_main_address != 0) &&
                            (is_principal_port(&clocks_private[the_clock],
                                               ntohs(((struct ptp_common_message_header *)buf)->sourcePortID)) != 0)) {
                          // the time of the Sync is used, not the time of the Follow_Up
                          uint64_t sync_time = 0;
                          if (sync_time_for_follow_up(&clocks_private[the_clock], buf, recv_len, &sync_time) != 0)
                            handle_follow_up(buf, recv_len, &clocks_private[the_clock], client_id, sync_time);
                        }
                        break;
                      case Sync:
                        note_sync(client_id, &clocks_private[the_clock]);
                        if ((clocks_private[the_clock].is_main_address != 0) &&
                            (is_principal_port(&clocks_private[the_clock],
                                               ntohs(((struct ptp_common_message_header *)buf)->sourcePortID)) != 0))
                          handle_sync(buf, recv_len, &clocks_private[the_clock], packet_time);
                        break;
                      default:
                        debug_print_buffer(2, sender_string, buf,
                                           recv_len); // unusual messages will have debug level 1.
                        break;
                      }
                    }
                  } // otherwise, just forget it for this client
                }
              }
            }
          }
        }
      }
      // if (retval >= 0)
      //  manage_clock_sources(reception_time, (clock_source_private_data *)&clocks_private);
      int i;
      for (i = 0; i < TIMED_TASKS; i++) {
        if (timed_tasks[i].trigger_time != 0) {
          int64_t time_to_wait = timed_tasks[i].trigger_time - reception_time;
          if (time_to_wait <= 0) {
            timed_tasks[i].trigger_time =
                timed_tasks[i].task(reception_time, timed_tasks[i].private_data);
          }
        }
      }
    }
  }
  // should never get to here, unless no sockets were ever opened.
  return 0;
}

void send_awakening_announcement_sequence(const uint64_t clock_id, const char *clock_ip,
                                          const int ip_family, const uint8_t priority1,
                                          const uint8_t priority2) {
  struct ptp_announce_message announce_message;
  struct ptp_announce_message *msg = &announce_message;
  size_t msg_length = sizeof(struct ptp_announce_message);
  memset((void *)msg, 0, msg_length);

  uint64_t my_clock_id = get_self_clock_id();
  msg->header.transportSpecificAndMessageID = 0x10 + Announce;
  msg->header.reservedAndVersionPTP = 0x02;
  msg->header.messageLength = htons(sizeof(struct ptp_announce_message));
  msg->header.flags = htons(0x0408);
  hcton64(my_clock_id, &msg->header.clockIdentity[0]);
  msg->header.sourcePortID = htons(32776);
  msg->header.controlField = 0x05;
  msg->header.logMessagePeriod = 0xFE;
  msg->announce.currentUtcOffset = htons(37);
  hcton64(my_clock_id, &msg->announce.grandmasterIdentity[0]);
  uint32_t my_clock_quality = 0xf8fe436a;
  msg->announce.grandmasterClockQuality = htonl(my_clock_quality);
  if (priority1 > 2) {
    msg->announce.grandmasterPriority1 =
        priority1 - 1; // make this announcement seem better than the clock we are about to ping
    msg->announce.grandmasterPriority2 = priority2;
  } else {
    warn("Cannot select a suitable priority for pinging clock %" PRIx64 " at %s.", clock_id,
         clock_ip);
    msg->announce.grandmasterPriority1 = 248;
    msg->announce.grandmasterPriority2 = 248;
  }
  msg->announce.timeSource = 160; // Internal Oscillator

  // get the socket for the correct port -- 320 -- and family -- IPv4 or IPv6 -- to send it
  // from.

  int s = 0;
  unsigned t;
  for (t = 0; t < sockets_open_stuff.sockets_open; t++) {
    if ((sockets_open_stuff.sockets[t].port == 320) &&
        (sockets_open_stuff.sockets[t].family == ip_family))
      s = sockets_open_stuff.sockets[t].number;
  }
  if (s == 0) {
    debug(1, "sending socket not found for clock %" PRIx64 " at %s, family %s.", clock_id, clock_ip,
          ip_family == AF_INET    ? "IPv4"
          : ip_family == AF_INET6 ? "IPv6"
                                  : "Unknown");
  } else {
    // debug(1, "Send message from socket %d.", s);

    const char *portname = "320";
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = 0;
    hints.ai_flags = AI_ADDRCONFIG;
    struct addrinfo *res = NULL;
    int err = getaddrinfo(clock_ip, portname, &hints, &res);
    if (err != 0) {
      debug(1, "failed to resolve remote socket address (err=%d)", err);
    } else {
      // here, we have the destination, so send it
      int ret = sendto(s, msg, msg_length, 0, res->ai_addr, res->ai_addrlen);
      if (ret == -1)
        debug(1, "result of sendto is %d.", ret);
      debug(2, "Send awaken Announce message to clock \"%" PRIx64 "\" at %s on %s.", clock_id,
            clock_ip, ip_family == AF_INET6 ? "IPv6" : "IPv4");

      if (priority1 < 254) {
        msg->announce.grandmasterPriority1 =
            priority1 + 1; // make this announcement seem worse than the clock we about to ping
      } else {
        warn("Cannot select a suitable priority for second ping of clock %" PRIx64 " at %s.",
             clock_id, clock_ip);
        msg->announce.grandmasterPriority1 = 250;
      }

      msg->announce.grandmasterPriority2 = priority2;
      usleep(150000);
      ret = sendto(s, msg, msg_length, 0, res->ai_addr, res->ai_addrlen);
      if (ret == -1)
        debug(1, "result of second sendto is %d.", ret);
      freeaddrinfo(res);
    }
  }
}

#define SYNCS_MISSING_AFTER 2000000000L // nanoseconds

uint64_t broadcasting_task(uint64_t call_time, __attribute__((unused)) void *private_data) {
  // Every client's clock table is swept: a silent clock is a per-client
  // condition now, since two clients can be watching the same IP and only one
  // of them may have stopped hearing from it.
  int client_id;
  for (client_id = 0; client_id < MAX_CLIENTS; client_id++) {
    if (client_is_in_use(client_id) == 0)
      continue;
    clock_source_private_data *clocks_private = clients[client_id].clocks_private;
    int i;
    for (i = 0; i < MAX_CLOCKS; i++) {
      if (clocks_private[i].announcements_without_syncs == ANNOUNCEMENTS_BEFORE_WAKEUP) {
        if (clocks_private[i].sync_number == 0) {
          // send an Announce message to attempt to waken this silent PTP clock by
          // getting it to negotiate with an apparently better clock
          // that then immediately sends another Announce message indicating that it's inferior
          // -- but only if no Sync has been received from any of the sender's addresses.

          clocks_private[i].announcements_without_syncs++; // +1 means done/parked
          if (clients[client_id].first_sync_seen == 0) {
            debug(1,
                  "Attempt to awaken a silent clock %" PRIx64
                  ", index %u, at sync_number %u at IP %s for client \"%s\".",
                  clocks_private[i].clock_id, i, clocks_private[i].sync_number,
                  clocks_private[i].ip, get_client_name(client_id));
            send_awakening_announcement_sequence(
                clocks_private[i].clock_id, clocks_private[i].ip, clocks_private[i].family,
                clocks_private[i].grandmasterPriority1, clocks_private[i].grandmasterPriority2);
          } else {
            debug(1,
                  "No attempt to awaken clock %" PRIx64
                  " at IP %s for client \"%s\": a Sync has been received from another address.",
                  clocks_private[i].clock_id, clocks_private[i].ip, get_client_name(client_id));
          }
        } else {
          debug(3,
                "Silent clock %" PRIx64
                " detected, index %u, at sync_number %u at IP %s for client \"%s\". No "
                "attempt to awaken it.",
                clocks_private[i].clock_id, i, clocks_private[i].sync_number,
                clocks_private[i].ip, get_client_name(client_id));
        }
      }
    }
  }

  // Syncs that have disappeared from the main address of a client's clock are logged once.
  // They are logged as back, in handle_sync(), when they return.
  uint64_t now = get_time_now();
  for (client_id = 0; (client_id < MAX_CLIENTS) && (debug_level() >= 1); client_id++) { // it is only for the log
    if (client_is_in_use(client_id) != 0) {
      clock_source_private_data *clocks_private = clients[client_id].clocks_private;
      int i;
      for (i = 0; i < MAX_CLOCKS; i++) {
        clock_source_private_data *record = &clocks_private[i];
        if ((record->is_main_address != 0) && (record->syncs_disappeared == 0) &&
            (record->last_sync_arrival_time != 0) &&
            (now - record->last_sync_arrival_time > SYNCS_MISSING_AFTER)) {
          debug(1, "Syncs from %s have disappeared.", record->ip);
          debug(1, "The last was %.3f seconds ago.",
                1e-9 * (double)(now - record->last_sync_arrival_time));
          debug(1, clients[client_id].clock_is_active != 0 ? "The client is active." : "The client is not active.");
          record->syncs_disappeared = 1;
        }
      }
    }
  }

  /*
    uint64_t announce_interval = 1;
    announce_interval = announce_interval << (8 + aPTPinitialLogAnnounceInterval);
    announce_interval = announce_interval * 1000000000;
    announce_interval = announce_interval >> 8; // nanoseconds
    return call_time + announce_interval;
  */
  return call_time + 50000000;
}
