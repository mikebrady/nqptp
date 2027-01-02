/*
 * This file is part of NQPTP.
 * Copyright (c) Mike Brady 2025
 * All rights reserved.
 *
 * Permission is hereby granted, free of charge, to any person
 * obtaining a copy of this software and associated documentation
 * files (the "Software"), to deal in the Software without
 * restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
 * OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
 * HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
 * WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE // for struct ucred
#endif

#include "nqptp-control-socket.h"
#include "debug.h"
#include "nqptp-clock-sources.h"
#include "nqptp-message-handlers.h"
#include "nqptp-shm-structures.h"
#include "nqptp.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef CONFIG_FOR_OPENBSD
// pledge() in main() does not allow Unix-domain sockets or creating files, so the control
// socket is not offered, and NQPTP can not be controlled.
#define NQPTP_NO_CONTROL_SOCKET 1
#endif

#ifdef NQPTP_NO_CONTROL_SOCKET

int control_socket_open(void) {
  warn("The control socket is not available on this system.");
  return -1;
}
int control_socket_add_to_set(__attribute__((unused)) fd_set *set) { return -1; }
void control_socket_service(__attribute__((unused)) fd_set *readable,
                            __attribute__((unused)) uint64_t now) {}
void control_socket_close(void) {}

#else

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0 // SO_NOSIGPIPE is set on the sockets instead, where there is one.
#endif

#define MAX_CONTROL_CONNECTIONS 32
#define CONTROL_HANDSHAKE_TIMEOUT_NS 3000000000L // a connection must say HELLO within 3 seconds
#define CONTROL_MAX_BAD_COMMANDS 16              // then the connection is closed
#define CONTROL_ACCEPTS_PER_PASS 8

typedef struct {
  int fd;          // -1 if this entry is not in use
  uint32_t serial; // never 0, never reused, so it identifies a connection for as long as we run
  uint64_t accepted_time;
  int client_id; // -1 until a HELLO or WATCH has been accepted
  int watching;  // not zero if this connection only watches a client that another connection owns
  uint32_t watched_owner; // the serial of the connection that owned the client when the watching began
  int bad_commands;
  size_t used;
  char buf[NQPTP_CONTROL_LINE_MAX];
  long peer_uid; // for the log; -1 if unknown
  long peer_pid; // for the log; -1 if unknown
} control_connection;

static control_connection connections[MAX_CONTROL_CONNECTIONS];
static int connections_initialised = 0;
static int listener = -1;
static int listener_path_is_ours = 0;
static uint32_t next_serial = 1;

static void init_connections(void) {
  if (connections_initialised == 0) {
    int i;
    for (i = 0; i < MAX_CONTROL_CONNECTIONS; i++)
      connections[i].fd = -1;
    connections_initialised = 1;
  }
}

static int make_nonblocking_and_cloexec(int fd) {
  int flags = fcntl(fd, F_GETFL);
  if ((flags == -1) || (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1))
    return -1;
  flags = fcntl(fd, F_GETFD);
  if ((flags == -1) || (fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == -1))
    return -1;
  return 0;
}

// Send a short reply. The connection is nonblocking and the reply is tiny and is the first thing
// sent on the connection, so it either goes at once or the peer is not behaving.
static int send_reply(control_connection *c, const char *text) {
  size_t length = strlen(text);
  ssize_t n = send(c->fd, text, length, MSG_NOSIGNAL);
  return ((n >= 0) && ((size_t)n == length)) ? 0 : -1;
}

static void close_connection(control_connection *c, const char *reason) {
  if (c->fd == -1)
    return;
  if (c->client_id != -1) {
    debug(1, "Control connection %u (pid %ld, uid %ld) for \"%s\" closed: %s.", c->serial,
          c->peer_pid, c->peer_uid, get_client_name(c->client_id), reason);
    // the client goes with the connection
    if (clients[c->client_id].owner_connection == c->serial)
      delete_client(c->client_id);
  } else {
    debug(2, "Control connection %u (pid %ld, uid %ld) closed: %s.", c->serial, c->peer_pid,
          c->peer_uid, reason);
  }
  close(c->fd);
  c->fd = -1;
  c->client_id = -1;
  c->watching = 0;
  c->used = 0;
}

static void reject_connection(control_connection *c, const char *reply, const char *reason) {
  (void)send_reply(c, reply); // best effort
  close_connection(c, reason);
}

// A line is "HELLO <version> <name>" or "WATCH <version> <name>" at first, and a command thereafter.
static void handle_line(control_connection *c, char *line, uint64_t now) {
  if (c->client_id == -1) {
    char *rest = line;
    char *word = strsep(&rest, " ");
    char *version = (rest != NULL) ? strsep(&rest, " ") : NULL;
    char *name = (rest != NULL) ? strsep(&rest, " ") : NULL;
    int is_watch = ((word != NULL) && (strcmp(word, "WATCH") == 0)) ? 1 : 0;
    if ((word == NULL) || ((strcmp(word, "HELLO") != 0) && (is_watch == 0)) || (version == NULL) ||
        (name == NULL) || (rest != NULL)) {
      warn("Control connection %u: expected a HELLO.", c->serial);
      reject_connection(c, "ERR protocol\n", "no valid HELLO");
      return;
    }
    char expected_version[16];
    snprintf(expected_version, sizeof(expected_version), "%d", NQPTP_CONTROL_PROTOCOL_VERSION);
    if (strcmp(version, expected_version) != 0) {
      warn("Control connection %u: unsupported protocol version \"%.16s\".", c->serial, version);
      reject_connection(c, "ERR version\n", "unsupported protocol version");
      return;
    }
    // The name has to be acceptable to shm_open and printable, as it goes into the log.
    int name_is_ok = shm_interface_name_is_acceptable(name);
    const char *np;
    for (np = name; (name_is_ok != 0) && (*np != '\0'); np++)
      if (((unsigned char)*np < 0x21) || ((unsigned char)*np > 0x7e))
        name_is_ok = 0;
    if (name_is_ok == 0) {
      warn("Control connection %u: unacceptable shared memory interface name.", c->serial);
      reject_connection(c, "ERR name\n", "unacceptable name");
      return;
    }
    int client_id = find_client_by_name(name);
    if (is_watch != 0) {
      // a watcher can only ask for the status of a client that exists and is owned by a connection
      if ((client_id == -1) || (clients[client_id].owner_connection == 0)) {
        reject_connection(c, "ERR none\n", "no such client to watch");
        return;
      }
      c->watching = 1;
      c->watched_owner = clients[client_id].owner_connection;
      c->client_id = client_id;
      char reply[64];
      snprintf(reply, sizeof(reply), "OK %d smi%u\n", NQPTP_CONTROL_PROTOCOL_VERSION,
               (unsigned int)NQPTP_SHM_STRUCTURES_VERSION);
      if (send_reply(c, reply) != 0) {
        close_connection(c, "could not send the reply to WATCH");
        return;
      }
      debug(3, "Control connection %u (pid %ld, uid %ld) is watching \"%s\".", c->serial, c->peer_pid,
            c->peer_uid, name);
      return;
    }
    if (client_id != -1) {
      warn("Control connection %u: \"%s\" is already in use by connection %u.", c->serial, name,
           clients[client_id].owner_connection);
      reject_connection(c, "ERR in-use\n", "name in use");
      return;
    }
    client_id = get_client_id(name);
    if (client_id == -1) {
      reject_connection(c, "ERR failed\n", "can not create the shared memory interface");
      return;
    }
    clients[client_id].owner_connection = c->serial;
    c->client_id = client_id;
    char reply[64];
    snprintf(reply, sizeof(reply), "OK %d smi%u\n", NQPTP_CONTROL_PROTOCOL_VERSION,
             (unsigned int)NQPTP_SHM_STRUCTURES_VERSION);
    if (send_reply(c, reply) != 0) {
      close_connection(c, "could not send the reply to HELLO");
      return;
    }
    debug(3, "Control connection %u (pid %ld, uid %ld) opened for \"%s\".", c->serial, c->peer_pid,
          c->peer_uid, name);
    return;
  }

  // A watcher can only ask for the status, and only while the client it watches is still the same one.
  if ((c->watching != 0) && (clients[c->client_id].owner_connection != c->watched_owner)) {
    reject_connection(c, "ERR gone\n", "the client being watched has gone");
    return;
  }

  // a command: T [ip ...], B, E, P or S
  int command_is_ok = 0;
  if ((line[0] == 'S') && ((line[1] == '\0') || (strcmp(line, "S keep") == 0)))
    command_is_ok = 1;
  else if (c->watching == 0) {
    if ((line[0] == 'T') && ((line[1] == '\0') || (line[1] == ' ')))
      command_is_ok = 1;
    else if (((line[0] == 'B') || (line[0] == 'E') || (line[0] == 'P')) && (line[1] == '\0'))
      command_is_ok = 1;
  }
  if (command_is_ok == 0) {
    c->bad_commands++;
    warn("Control connection %u (\"%s\"): unrecognised command.", c->serial,
         get_client_name(c->client_id));
    if (c->bad_commands >= CONTROL_MAX_BAD_COMMANDS)
      close_connection(c, "too many unrecognised commands");
    return;
  }
  debug(3, "Control connection %u (\"%s\"): \"%s\".", c->serial, get_client_name(c->client_id),
        line);
  if (line[0] == 'S') {
    // the only command that has a reply
    char *reply = make_status_reply(c->client_id, now, line[1] == '\0' ? 0 : 1);
    if (reply == NULL) {
      close_connection(c, "could not make the status reply");
    } else {
      if (send_reply(c, reply) != 0)
        close_connection(c, "could not send the status reply");
      free(reply);
    }
  } else {
    process_client_command(c->client_id, line, now);
  }
}

static void read_connection(control_connection *c, uint64_t now) {
  ssize_t n = recv(c->fd, c->buf + c->used, sizeof(c->buf) - c->used, 0);
  if (n == 0) {
    close_connection(c, "closed by the client");
    return;
  }
  if (n < 0) {
    if ((errno != EAGAIN) && (errno != EWOULDBLOCK) && (errno != EINTR)) {
      debug(1, "Control connection %u: recv error %d.", c->serial, errno);
      close_connection(c, "read error");
    }
    return;
  }
  c->used += (size_t)n;

  // process every complete line
  size_t start = 0;
  while (c->fd != -1) {
    char *newline = memchr(c->buf + start, '\n', c->used - start);
    if (newline == NULL)
      break;
    size_t length = (size_t)(newline - (c->buf + start));
    char *line = c->buf + start;
    line[length] = '\0';
    if ((length > 0) && (line[length - 1] == '\r'))
      line[--length] = '\0';
    start += (size_t)(newline - (c->buf + start)) + 1;
    if (strlen(line) != length) {
      warn("Control connection %u: a line contains a NUL.", c->serial);
      close_connection(c, "protocol error");
      break;
    }
    handle_line(c, line, now);
  }
  if (c->fd == -1)
    return;
  if (start > 0) {
    memmove(c->buf, c->buf + start, c->used - start);
    c->used -= start;
  }
  if (c->used >= sizeof(c->buf)) { // a full buffer with no newline in it
    warn("Control connection %u: line too long.", c->serial);
    close_connection(c, "line too long");
  }
}

static void accept_connections(uint64_t now) {
  int count;
  for (count = 0; count < CONTROL_ACCEPTS_PER_PASS; count++) {
    int fd = accept(listener, NULL, NULL);
    if (fd == -1) {
      if ((errno != EAGAIN) && (errno != EWOULDBLOCK) && (errno != EINTR) &&
          (errno != ECONNABORTED))
        debug(1, "accept on the control socket failed with error %d.", errno);
      return;
    }
    if ((fd >= FD_SETSIZE) || (make_nonblocking_and_cloexec(fd) != 0)) {
      close(fd);
      continue;
    }
#ifdef SO_NOSIGPIPE
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#endif
    int i;
    control_connection *c = NULL;
    for (i = 0; (c == NULL) && (i < MAX_CONTROL_CONNECTIONS); i++)
      if (connections[i].fd == -1)
        c = &connections[i];
    if (c == NULL) {
      warn("Too many control connections -- refusing one.");
      (void)send(fd, "ERR busy\n", 9, MSG_NOSIGNAL);
      close(fd);
      continue;
    }
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    c->serial = next_serial++;
    if (next_serial == 0)
      next_serial = 1;
    c->accepted_time = now;
    c->client_id = -1;
    c->watching = 0;
    c->peer_uid = -1;
    c->peer_pid = -1;
#ifdef SO_PEERCRED
    struct ucred cred;
    socklen_t cred_length = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_length) == 0) {
      c->peer_uid = (long)cred.uid;
      c->peer_pid = (long)cred.pid;
    }
#else
    uid_t uid;
    gid_t gid;
    if (getpeereid(fd, &uid, &gid) == 0)
      c->peer_uid = (long)uid;
#endif
    debug(2, "Control connection %u (pid %ld, uid %ld) accepted.", c->serial, c->peer_pid,
          c->peer_uid);
  }
}

int control_socket_open(void) {
  init_connections();
  if (listener != -1)
    return 0;

  // The directory must be ours (or root's) and nobody else's to write to, otherwise someone else
  // could put something in its place.
  struct stat st;
  if ((mkdir(NQPTP_CONTROL_SOCKET_DIRECTORY, 0755) == -1) && (errno != EEXIST)) {
    warn("Can not set up the control socket: can not create \"%s\": %s.",
         NQPTP_CONTROL_SOCKET_DIRECTORY, strerror(errno));
    return -1;
  }
  if (lstat(NQPTP_CONTROL_SOCKET_DIRECTORY, &st) == -1) {
    warn("Can not set up the control socket: can not examine \"%s\": %s.",
         NQPTP_CONTROL_SOCKET_DIRECTORY, strerror(errno));
    return -1;
  }
  if ((!S_ISDIR(st.st_mode)) || ((st.st_uid != geteuid()) && (st.st_uid != 0)) ||
      ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0)) {
    warn("Can not set up the control socket: \"%s\" is not a directory that belongs to this user or "
         "root and is closed to writing by others.",
         NQPTP_CONTROL_SOCKET_DIRECTORY);
    return -1;
  }

  // remove a socket left behind by an earlier run. Anything else in the way is left alone.
  if (lstat(NQPTP_CONTROL_SOCKET_PATH, &st) == 0) {
    if (!S_ISSOCK(st.st_mode)) {
      warn("Can not set up the control socket: \"%s\" exists and is not a socket.",
           NQPTP_CONTROL_SOCKET_PATH);
      return -1;
    }
    if (unlink(NQPTP_CONTROL_SOCKET_PATH) == -1) {
      warn("Can not set up the control socket: can not remove the old \"%s\": %s.",
           NQPTP_CONTROL_SOCKET_PATH, strerror(errno));
      return -1;
    }
  }

  struct sockaddr_un address;
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  if (strlen(NQPTP_CONTROL_SOCKET_PATH) >= sizeof(address.sun_path)) {
    warn("Can not set up the control socket: the pathname is too long.");
    return -1;
  }
  strcpy(address.sun_path, NQPTP_CONTROL_SOCKET_PATH);

  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if ((fd == -1) || (make_nonblocking_and_cloexec(fd) != 0)) {
    warn("Can not set up the control socket: can not create a socket: %s.", strerror(errno));
    if (fd != -1)
      close(fd);
    return -1;
  }

  // bind with no access for anyone else, then open it to all local users: connecting needs write
  // permission on the socket. This leaves no moment when it is more open than intended.
  mode_t old_umask = umask(0177);
  int bind_result = bind(fd, (struct sockaddr *)&address, sizeof(address));
  int bind_errno = errno;
  (void)umask(old_umask);
  if (bind_result == -1) {
    warn("Can not set up the control socket: can not bind \"%s\": %s.", NQPTP_CONTROL_SOCKET_PATH,
         strerror(bind_errno));
    close(fd);
    return -1;
  }
  listener_path_is_ours = 1;
  if ((chmod(NQPTP_CONTROL_SOCKET_PATH, 0666) == -1) || (listen(fd, 16) == -1)) {
    warn("Can not set up the control socket: can not set up \"%s\": %s.", NQPTP_CONTROL_SOCKET_PATH,
         strerror(errno));
    close(fd);
    unlink(NQPTP_CONTROL_SOCKET_PATH);
    listener_path_is_ours = 0;
    return -1;
  }
  listener = fd;
  debug(1, "Control socket \"%s\" is open.", NQPTP_CONTROL_SOCKET_PATH);
  return 0;
}

int control_socket_add_to_set(fd_set *set) {
  init_connections();
  int highest = -1;
  int i;
  if (listener != -1) {
    FD_SET(listener, set);
    highest = listener;
  }
  for (i = 0; i < MAX_CONTROL_CONNECTIONS; i++)
    if (connections[i].fd != -1) {
      FD_SET(connections[i].fd, set);
      if (connections[i].fd > highest)
        highest = connections[i].fd;
    }
  return highest;
}

void control_socket_service(fd_set *readable, uint64_t now) {
  init_connections();
  int i;
  // First deal with the connections we have, so that a connection that has gone is noticed
  // before a new one that is replacing it is welcomed.
  for (i = 0; i < MAX_CONTROL_CONNECTIONS; i++) {
    control_connection *c = &connections[i];
    if (c->fd == -1)
      continue;
    if (FD_ISSET(c->fd, readable))
      read_connection(c, now);
    if ((c->fd != -1) && (c->client_id == -1) &&
        ((int64_t)(now - c->accepted_time) > CONTROL_HANDSHAKE_TIMEOUT_NS))
      close_connection(c, "no HELLO in time");
  }
  if ((listener != -1) && (FD_ISSET(listener, readable)))
    accept_connections(now);
}

void control_socket_close(void) {
  init_connections();
  int i;
  for (i = 0; i < MAX_CONTROL_CONNECTIONS; i++)
    close_connection(&connections[i], "NQPTP is stopping");
  if (listener != -1) {
    close(listener);
    listener = -1;
  }
  if (listener_path_is_ours != 0) {
    unlink(NQPTP_CONTROL_SOCKET_PATH);
    listener_path_is_ours = 0;
  }
}

#endif
