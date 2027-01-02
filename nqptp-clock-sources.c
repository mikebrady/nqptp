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

#include "nqptp-clock-sources.h"
#include "debug.h"
#include "general-utilities.h"
#include "nqptp-ptp-definitions.h"
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h> // for ftruncate and others
#include <unistd.h>    // for ftruncate and others

#include <fcntl.h>      /* For O_* constants */
#include <sys/mman.h>   // for shared memory stuff
#include <sys/select.h> // for fd_set
#include <sys/stat.h>   // umask

#if defined(CONFIG_FOR_FREEBSD) || defined(CONFIG_FOR_DARWIN)
#include <netinet/in.h>
#endif

#ifndef FIELD_SIZEOF
#define FIELD_SIZEOF(t, f) (sizeof(((t *)0)->f))
#endif

// Each client owns its clock table and its shared memory interface -- there is
// deliberately no daemon-wide clock table or shared memory region any more.
client_record clients[MAX_CLIENTS];

const char *get_client_name(int client_id) {
  if ((client_id >= 0) && (client_id < MAX_CLIENTS)) {
    return clients[client_id].shm_interface_name;
  } else {
    return "";
  }
}

int client_is_in_use(int client_id) {
  if ((client_id >= 0) && (client_id < MAX_CLIENTS))
    return clients[client_id].shm_interface_name[0] != '\0';
  return 0;
}

// Names come from control messages, so check them before use. This is the same rule that
// shairport-sync applies to its own configured name: a leading '/', no other '/', and between
// 2 and 63 characters, so that the name fits in a client record with its terminating NUL.
int shm_interface_name_is_acceptable(const char *name) {
  size_t len = strlen(name);
  return (len >= 2) && (len < FIELD_SIZEOF(client_record, shm_interface_name)) &&
         (name[0] == '/') && (strchr(name + 1, '/') == NULL);
}

int find_client_by_name(const char *client_shared_memory_interface_name) {
  int i;
  if (client_shared_memory_interface_name != NULL)
    for (i = 0; i < MAX_CLIENTS; i++)
      if ((clients[i].shm_interface_name[0] != '\0') &&
          (strcmp(clients[i].shm_interface_name, client_shared_memory_interface_name) == 0))
        return i;
  return -1;
}

void reset_client_state(int client_id) {
  if (client_is_in_use(client_id) == 0)
    return;
  client_record *client = &clients[client_id];
  if (client->shared_memory != NULL) {
    // zero it
    memset(client->shared_memory, 0, sizeof(struct shm_structure));
    client->shared_memory->version = NQPTP_SHM_STRUCTURES_VERSION;
  }
  // start this client with an empty timing peer group of its own
  memset(client->clocks_private, 0, sizeof(client->clocks_private));
  client->clock_is_active = 0;
  client->clock_validity_expiration_time = 0;
  client->reset_clock_smoothing = 0;
  client->first_sync_seen = 0;
  client->peer_group_generation = 0;
  client->last_status_time = 0;
}

int get_client_id(char *client_shared_memory_interface_name) {
  int response = -1; // signify not found
  if (client_shared_memory_interface_name != NULL) {
    int i = 0;
    // first, see if yu can find it anywhere
    while ((response == -1) && (i < MAX_CLIENTS)) {
      if (strcmp(clients[i].shm_interface_name, client_shared_memory_interface_name) == 0)
        response = i;
      else
        i++;
    }

    if (response == -1) { // no match, so create one
      i = 0;
      while ((response == -1) && (i < MAX_CLIENTS)) {
        if (clients[i].shm_interface_name[0] == '\0')
          response = i;
        else
          i++;
      }
      if (response != -1) {
        // The name came from a control message, so check it before using it. It must be a
        // plain POSIX shared memory name that fits in the record, with its terminating NUL.
        if (shm_interface_name_is_acceptable(client_shared_memory_interface_name) == 0) {
          warn("Rejecting an unacceptable shared memory interface name on the control connection.");
          return -1;
        }
        strncpy(clients[i].shm_interface_name, client_shared_memory_interface_name,
                sizeof(clients[i].shm_interface_name) - 1);
        clients[i].shm_interface_name[sizeof(clients[i].shm_interface_name) - 1] = '\0';
        // create the named smi interface

        // open a shared memory interface.
        debug(3, "Create a shm interface named \"%s\"", clients[i].shm_interface_name);
        clients[i].shm_fd = -1;
        clients[i].shared_memory = NULL;

        // Owner (NQPTP) read/write; everyone else read-only.
        mode_t oldumask = umask(0);
        clients[i].shm_fd = shm_open(clients[i].shm_interface_name, O_RDWR | O_CREAT, 0644);
        int shm_open_errno = errno;
        (void)umask(oldumask);

        // A failure here is caused by a message from a client, so it must not stop the daemon:
        // log it, release the slot and refuse this client.
        const char *failure = NULL;
        if (clients[i].shm_fd == -1) {
          errno = shm_open_errno;
          failure = "cannot open shared memory";
        } else if (fchmod(clients[i].shm_fd, 0644) == -1) {
          // O_CREAT leaves the mode of an existing segment (e.g. one left by an earlier run)
          // unchanged, so set it explicitly.
          failure = "cannot set the mode of shared memory";
        } else if (shm_ftruncate(clients[i].shm_fd, sizeof(struct shm_structure)) == -1) {
          failure = "failed to set size of shared memory";
        } else {
#if defined(CONFIG_FOR_FREEBSD) || defined(CONFIG_FOR_DARWIN)
          clients[i].shared_memory = (struct shm_structure *)mmap(
              NULL, sizeof(struct shm_structure), PROT_READ | PROT_WRITE, MAP_SHARED,
              clients[i].shm_fd, 0);
#endif
#ifdef CONFIG_FOR_LINUX
          clients[i].shared_memory = (struct shm_structure *)mmap(
              NULL, sizeof(struct shm_structure), PROT_READ | PROT_WRITE,
              MAP_LOCKED | MAP_SHARED, clients[i].shm_fd, 0);
#endif
          if (clients[i].shared_memory == (struct shm_structure *)MAP_FAILED) {
            clients[i].shared_memory = NULL;
            failure = "failed to mmap shared memory";
          }
        }

        if (failure != NULL) {
          warn("%s \"%s\": %s.", failure, clients[i].shm_interface_name, strerror(errno));
          if (clients[i].shm_fd != -1) {
            (void)close(clients[i].shm_fd);
            (void)shm_unlink(clients[i].shm_interface_name); // don't leave an unusable segment
          }
          clients[i].shm_fd = -1;
          clients[i].shm_interface_name[0] = '\0'; // vacate the slot
          return -1;
        }

        if ((close(clients[i].shm_fd) == -1)) {
          warn("error closing \"%s\" after mapping.", client_shared_memory_interface_name);
        }

        clients[i].owner_connection = 0; // not owned by any control connection
        reset_client_state(i);
      } else {
        debug(1, "could not create a client record for client \"%s\".",
              client_shared_memory_interface_name);
      }
    }
  } else {
    debug(1, "no client_shared_memory_interface_name");
  }
  debug(3, "get_client_id \"%s\" response %d", client_shared_memory_interface_name, response);
  return response;
}

int delete_client(int client_id) {
  int response = 0; // okay unless something happens
  if (clients[client_id].shm_interface_name[0] != '\0') {
    if (clients[client_id].shared_memory != NULL) {
      // mmap cleanup
      if (munmap(clients[client_id].shared_memory, sizeof(struct shm_structure)) != 0) {
        debug(1, "error unmapping shared memory");
        response = -1;
      }
      // shm_open cleanup
      if (shm_unlink(clients[client_id].shm_interface_name) == -1) {
        debug(1, "error unlinking shared memory \"%s\"", clients[client_id].shm_interface_name);
        response = -1;
      }
    }
    clients[client_id].owner_connection = 0;
    clients[client_id].shm_interface_name[0] = '\0'; // remove the name to signify it's vacant
  }
  return response;
}

int delete_clients() {
  int response = 0; // okay unless something happens
  int i;
  for (i = 0; i < MAX_CLIENTS; i++)
    if (delete_client(i) != 0)
      response = -1;
  return response;
}

int find_clock_source_record(char *sender_string, clock_source_private_data *clocks_private_info) {
  // return the index of the clock in the clock information arrays or -1
  int response = -1;
  int i = 0;
  int found = 0;
  while ((found == 0) && (i < MAX_CLOCKS)) {
    if (((clocks_private_info[i].flags & (1 << clock_is_in_use)) != 0) &&
        (strcasecmp(sender_string, (const char *)&clocks_private_info[i].ip) == 0))
      found = 1;
    else
      i++;
  }
  if (found == 1)
    response = i;
  return response;
}

int create_clock_source_record(char *sender_string,
                               clock_source_private_data *clocks_private_info) {
  // return the index of a clock entry in the clock information arrays or -1 if full
  // initialise the entries in the shared and private arrays
  int response = -1;
  int i = 0;
  int found = 0; // trying to find an unused entry
  while ((found == 0) && (i < MAX_CLOCKS)) {
    if ((clocks_private_info[i].flags & (1 << clock_is_in_use)) == 0)
      found = 1;
    else
      i++;
  }

  if (found == 1) {
    int family = 0;

    // check its ipv4/6 family -- derived from https://stackoverflow.com/a/3736377, with thanks.
    struct addrinfo hint, *res = NULL;
    memset(&hint, '\0', sizeof hint);
    hint.ai_family = PF_UNSPEC;
    hint.ai_flags = AI_NUMERICHOST;
    if (getaddrinfo(sender_string, NULL, &hint, &res) == 0) {
      family = res->ai_family;
      freeaddrinfo(res);
      response = i;
      memset(&clocks_private_info[i], 0, sizeof(clock_source_private_data));
      strncpy((char *)&clocks_private_info[i].ip, sender_string,
              FIELD_SIZEOF(clock_source_private_data, ip) - 1);
      clocks_private_info[i].family = family;
      clocks_private_info[i].monitoring_start_time = get_time_now();
      clocks_private_info[i].flags |= (1 << clock_is_in_use);
      debug(3, "create record for ip: %s, family: %s.", &clocks_private_info[i].ip,
            clocks_private_info[i].family == AF_INET6 ? "IPv6" : "IPv4");
    } else {
      debug(1, "cannot getaddrinfo for ip: %s.", sender_string);
    }
  } else {
    debug(1, "Clock tables full!");
  }
  return response;
}

void update_master_clock_info(int client_id, uint64_t master_clock_id, const char *ip,
                              uint64_t local_time,
                              uint64_t local_to_master_offset,
                              uint64_t clock_change_offset,
                              uint64_t mastership_start_time) {
  // The update lands in the requesting client's own shared memory interface
  // only. Writing it to a single daemon-wide region is what let one client's
  // "stop timing" blank the master clock every other client was reading.
  if (client_is_in_use(client_id) == 0) {
    debug(1, "update_master_clock_info for unknown client id %d ignored.", client_id);
    return;
  }
  struct shm_structure *shared_memory = clients[client_id].shared_memory;
  if (shared_memory == NULL)
    return;

  // to ensure that a full update has taken place, the
  // reader must ensure that the main and secondary
  // structures are identical

  shared_memory->main.master_clock_id = master_clock_id;
  if (ip != NULL) {
    shared_memory->main.master_clock_start_time = mastership_start_time;
    shared_memory->main.local_time = local_time;
    shared_memory->main.local_to_master_time_offset = local_to_master_offset;
    shared_memory->main.clock_change_offset = clock_change_offset;
  } else {
    shared_memory->main.master_clock_start_time = 0;
    shared_memory->main.local_time = 0;
    shared_memory->main.local_to_master_time_offset = 0;
    shared_memory->main.clock_change_offset = 0;
  }
  __sync_synchronize();
  shared_memory->secondary = shared_memory->main;
  __sync_synchronize();
}
