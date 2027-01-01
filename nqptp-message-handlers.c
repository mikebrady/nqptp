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
#include <arpa/inet.h> // ntohl and ntohs
#include <ctype.h>   // isxdigit
#include <string.h>    //strsep

#include <stdio.h>  // snprintf
#include <stdlib.h> // drand48
#include <unistd.h> // usleep

#include "debug.h"
#include "general-utilities.h"
#include "nqptp-message-handlers.h"
#include "nqptp-ptp-definitions.h"
#include "nqptp-utilities.h"

char hexcharbuffer[16384];

char *hex_string(void *buf, size_t buf_len) {
  uint8_t *tbuf = (uint8_t *)buf;
  char *obfp = hexcharbuffer;
  size_t obfc;
  if (buf_len > (sizeof(hexcharbuffer) - 1) / 2)
    buf_len = (sizeof(hexcharbuffer) - 1) / 2; // make sure it fits, with its terminating NUL
  for (obfc = 0; obfc < buf_len; obfc++) {
    snprintf(obfp, 3, "%02X", (unsigned int)*tbuf);
    obfp += 2;
    tbuf = tbuf + 1;
  };
  *obfp = 0;
  return hexcharbuffer;
}

// Process one control command -- "T [ip ...]", "B", "E" or "P" -- for a client.
// args is the text that follows the client's name (or follows the HELLO handshake), starting with
// the command letter. It may be modified. It may be NULL, which is taken as a bare "T".
void process_client_command(int client_id, char *args, uint64_t reception_time) {
  client_record *client = &clients[client_id];
  clock_source_private_data *clock_private_info = client->clocks_private;
  char *ip_list = args;
  char *command = NULL;

  if (ip_list != NULL)
    command = strsep(&ip_list, " ");

  // "B" is for play begin/resume. Assumes a "T <ip>" already
  // "E" is for play end/stop.
  // "P" is for pause (currently Buffered Audio only).
  //
  // "T <ip>" is for the IP address of a timer.
  // "T" means no active timer.
  // clock_is_active is made true by Play and false by Pause or End.
  if (command != NULL) {
    if ((strcmp(command, "B") == 0) && (ip_list == NULL)) {
      debug(3, "Play.");
      // We want to avoid, as much as possible, resetting the clock smoothing.
      // If we know the clock is already active or
      // if it's only been a short time since we know it was last active
      // then we will not reset the clock.
      if (client->clock_is_active) {
        debug(2, "clock is already active");
      } else {
        // Find out if the clock is active i.e. not sleeping.
        // We know it is active between "B" and "E" commands.
        // We also know it is active for brief periods after the "T" and "E" commands are
        // received. If it is not definitely active, we will reset smoothing.
        int will_ask_for_a_reset = 0;
        if (client->clock_validity_expiration_time == 0) {
          debug(1, "no clock_validity_expiration_time.");
          will_ask_for_a_reset = 1;
        } else {
          int64_t time_to_clock_expiration =
              client->clock_validity_expiration_time - reception_time;
          // timings obtained with an iPhone Xs Max on battery save

          // around 30 seconds at a buffered audio pause on an iphone.
          // around 1 second after a buffered audio stop on an iphone
          // 10 seconds after a "T" from an iPhone that immediately sleeps
          // more than a minute from "T" from a HomePod mini.

          if (time_to_clock_expiration < 0) {
            debug(2, "Clock validity may have expired, so ask for a reset.");
            will_ask_for_a_reset = 1;
          }
        }
        if (will_ask_for_a_reset != 0) {
          debug(2, "Reset clock smoothing");
          client->reset_clock_smoothing = 1;
        }
      }
      client->clock_is_active = 1;
      client->clock_validity_expiration_time = 0;
    } else if ((strcmp(command, "E") == 0) && (ip_list == NULL)) {
      debug(3, "Stop");
      debug(1, "An 'E' command was received.");
      if (client->clock_is_active) {
        debug(3, "reset clock_validity_expiration_time to 2.25 seconds in the future.");
        client->clock_validity_expiration_time =
            reception_time + 2250000000; // expiration time can be very soon after an "E"
        client->clock_is_active = 0;
      } else {
        debug(2, "clock is already inactive.");
      }
    } else if ((strcmp(command, "P") == 0) && (ip_list == NULL)) {
      debug(2, "Pause");
      // A pause always seems to turn into a Stop in now more than a few seconds, and the
      // clock keeps going, it seems so there is nothing to do here.
    } else if ((command == NULL) || ((strcmp(command, "T") == 0) && (ip_list == NULL))) {
      debug(3, "Stop Timing for client \"%s\".", get_client_name(client_id));
      client->clock_is_active = 0;
      client->first_follow_up_seen = 0;
      debug(3, "Clear timing peer group.");
      // Clear only THIS client's clocks. When this cleared a daemon-wide
      // table, a room leaving an AirPlay 2 group took every other room on
      // the host down with it.
      int gc;
      for (gc = 0; gc < MAX_CLOCKS; gc++) {
        memset(&clock_private_info[gc], 0, sizeof(clock_source_private_data));
      }
      // this client's SMI may have obsolete stuff in it
      update_master_clock_info(client_id, 0, NULL, 0, 0, 0, 0);
    } else if (strcmp(command, "T") == 0) {
      debug(3, "Start Timing for client \"%s\".", get_client_name(client_id));
      // Split the list of addresses into tokens. Empty tokens (from repeated spaces) are skipped
      // and anything beyond the size of the clock table could not be used anyway.
      char *address[MAX_CLOCKS];
      int addresses = 0;
      char *token;
      while ((addresses < MAX_CLOCKS) && ((token = strsep(&ip_list, " ")) != NULL)) {
        if (token[0] != '\0')
          address[addresses++] = token;
      }
      if ((ip_list != NULL) && (ip_list[0] != '\0'))
        debug(1, "Timing peer list for client \"%s\" is too long. Ignoring the excess.",
              get_client_name(client_id));

      // The first item may be the identity of the clock: 16 hexadecimal digits, or "-" if unknown.
      // Addresses always contain a '.' or a ':', so they can not be mistaken for it.
      int has_expected_clock_id = 0;
      uint64_t expected_clock_id = 0;
      char **addresses_start = address;
      if (addresses > 0) {
        int is_id = (strlen(address[0]) == 16) ? 1 : 0;
        size_t d;
        for (d = 0; (is_id != 0) && (d < 16); d++)
          if (isxdigit((unsigned char)address[0][d]) == 0)
            is_id = 0;
        if (is_id != 0) {
          has_expected_clock_id = 1;
          expected_clock_id = strtoull(address[0], NULL, 16);
        }
        if ((is_id != 0) || (strcmp(address[0], "-") == 0)) {
          addresses_start = address + 1;
          addresses--;
        }
      }

      // Keep what is known about an address that is in the new list, and delete the rest.
      int gc;
      for (gc = 0; gc < MAX_CLOCKS; gc++) {
        if ((clock_private_info[gc].flags & (1 << clock_is_in_use)) == 0)
          continue;
        int in_new_list = 0;
        int a;
        for (a = 0; (in_new_list == 0) && (a < addresses); a++)
          if (strcasecmp(addresses_start[a], (const char *)&clock_private_info[gc].ip) == 0)
            in_new_list = 1;
        // a record for a different clock, found at the same address, is not kept
        if ((in_new_list != 0) && (has_expected_clock_id != 0) &&
            (clock_private_info[gc].clock_id != 0) &&
            (clock_private_info[gc].clock_id != expected_clock_id))
          in_new_list = 0;
        if (in_new_list != 0) {
          // to allow a possibly silent clock to be revisited when it is in a timing peer list
          clock_private_info[gc].announcements_without_followups = 0;
          clock_private_info[gc].follow_up_number = 0;
          debug(2, "Keep the clock record for %s.", (const char *)&clock_private_info[gc].ip);
        } else {
          debug(2, "Delete the clock record for %s.", (const char *)&clock_private_info[gc].ip);
          memset(&clock_private_info[gc], 0, sizeof(clock_source_private_data));
        }
      }

      // Monitor every address in the list. The first is the main address, which is the one used
      // for timing. The others are only watched for Follow_Up messages.
      int a;
      for (a = 0; a < addresses; a++) {
        // look for the IP in the list of clocks, and create an entry if not there
        int t = find_clock_source_record(addresses_start[a], clock_private_info);
        if (t == -1)
          t = create_clock_source_record(addresses_start[a], clock_private_info);
        if (t != -1) { // if the clock table is not full, okay
          clock_private_info[t].is_main_address = (a == 0) ? 1 : 0;
          clock_private_info[t].has_expected_clock_id = has_expected_clock_id;
          clock_private_info[t].expected_clock_id = expected_clock_id;
          clock_private_info[t].mismatch_reported = 0;
          if (a == 0)
            debug(3, "Monitor clock at %s.", addresses_start[a]);
          else
            debug(3, "Watch for Follow_Up messages from %s.", addresses_start[a]);
        }
        // otherwise, drop it
      }
      // a new clock timing record will be started now
      debug(3, "reset clock_validity_expiration_time to 5.0 seconds in the future.");
      client->clock_validity_expiration_time =
          reception_time + 5000000000L; // clock can stop as soon as 6 seconds after a "T"
    } else {
      warn("Unrecognised string on the control connection.");
    }
  }
}

clock_source_private_data *find_main_record(clock_source_private_data *clocks_private) {
  clock_source_private_data *main_record = NULL;
  int c;
  for (c = 0; c < MAX_CLOCKS; c++)
    if (((clocks_private[c].flags & (1 << clock_is_in_use)) != 0) &&
        (clocks_private[c].is_main_address != 0) && (main_record == NULL))
      main_record = &clocks_private[c];
  return main_record;
}

int is_timed_address(clock_source_private_data *clocks_private,
                     const clock_source_private_data *record, uint64_t packet_clock_id) {
  int response = 0;
  const clock_source_private_data *main_record = find_main_record(clocks_private);
  if (main_record != NULL) {
    if (record->is_main_address != 0)
      response = 1;
    else if ((packet_clock_id != 0) &&
             ((packet_clock_id == main_record->clock_id) ||
              (packet_clock_id == main_record->grandmasterIdentity)))
      response = 1;
  }
  return response;
}

// Is an address relevant to a client? The main address always is. Another address is relevant if
// a message from it carries the identity of the main clock or of the main clock's grandmaster,
// so that every address of the main clock, and every address of its grandmaster if that is a
// different clock, is relevant. Nothing else is. The main clock's identity is what the client said
// it should be, if it did, and what the messages from the main address actually carry.
// If nothing is known yet about the main clock, or nothing has been heard from the address
// (an identity of zero), the address is taken to be relevant for the time being.
int clock_id_is_relevant(clock_source_private_data *clocks_private,
                         const clock_source_private_data *record, uint64_t id) {
  int response = 1;
  if ((record->is_main_address == 0) && (id != 0)) {
    const clock_source_private_data *main_record = find_main_record(clocks_private);
    uint64_t known[5] = {0, 0, 0, 0, 0}; // zero means "not known"
    known[0] = record->has_expected_clock_id != 0 ? record->expected_clock_id : 0;
    if (main_record != NULL) {
      known[1] = main_record->last_packet_clock_id;
      known[2] = main_record->clock_id;
      known[3] = main_record->grandmasterIdentity;
      known[4] = main_record->last_grandmaster_id;
    }
    int anything_known = 0;
    int matches = 0;
    int k;
    for (k = 0; k < 5; k++) {
      if (known[k] != 0) {
        anything_known = 1;
        if (known[k] == id)
          matches = 1;
      }
    }
    response = ((anything_known == 0) || (matches != 0)) ? 1 : 0;
  }
  return response;
}

// Decide whether to act on a message, given the clock identity in it. Messages from the main
// address are always acted on, though a difference from the identity the client expected is logged.
// Messages from another address are acted on only if the address is relevant (see above).
int packet_clock_id_is_acceptable(int client_id, clock_source_private_data *clocks_private,
                                  int the_clock, uint64_t packet_clock_id, const char *address) {
  int response = 1;
  clock_source_private_data *record = &clocks_private[the_clock];
  if (record->is_main_address == 0) {
    response = clock_id_is_relevant(clocks_private, record, packet_clock_id);
    if (response != 0) {
      record->mismatch_reported = 0; // so a later mismatch will be reported
    } else if (record->mismatch_reported == 0) {
      record->mismatch_reported = 1;
      debug(3, "dropping %s/%016" PRIx64 " for %s", address, packet_clock_id,
            get_client_name(client_id));
    }
  } else if ((record->has_expected_clock_id != 0) &&
             (packet_clock_id != record->expected_clock_id)) {
    if (record->mismatch_reported == 0) {
      record->mismatch_reported = 1;
      debug(1,
            "The clock identity of PTP messages from the main address %s for client \"%s\" is "
            "%" PRIx64 ", not the expected %" PRIx64 ". They are not ignored.",
            address, get_client_name(client_id), packet_clock_id, record->expected_clock_id);
    }
  } else {
    record->mismatch_reported = 0; // so a later mismatch will be reported
  }
  return response;
}

void count_message(clock_source_private_data *clock_private_info, int message_type, int accepted,
                   uint64_t packet_clock_id, const char *buf, ssize_t recv_len) {
  clock_private_info->last_packet_clock_id = packet_clock_id;
  const struct ptp_announce_message *announce = NULL;
  if ((message_type == Announce) && ((size_t)recv_len >= sizeof(struct ptp_announce_message))) {
    announce = (const struct ptp_announce_message *)buf;
    clock_private_info->last_grandmaster_id =
        (((uint64_t)nctohl(&announce->announce.grandmasterIdentity[0])) << 32) +
        nctohl(&announce->announce.grandmasterIdentity[4]);
  }
  // Everything else is for --statistics, or for the log at debug level 2 and above, so nothing
  // more is done without one of them.
  if ((statistics_requested != 0) || (debug_level() >= 2)) {
    if (recv_len >= (ssize_t)sizeof(struct ptp_common_message_header)) {
      const struct ptp_common_message_header *header = (const struct ptp_common_message_header *)buf;
      ptp_stream *stream = stream_for_port(clock_private_info, ntohs(header->sourcePortID));
      if (stream != NULL) {
        // The first message from a PTP port is logged, to show which PTP ports an address uses.
        if (stream->packet_clock_id == 0) {
          unsigned int streams_so_far = 0;
          unsigned int s = 0;
          for (s = 0; s < MAX_PTP_STREAMS; s++) {
            if (clock_private_info->streams[s].in_use != 0)
              streams_so_far++;
          }
          debug(3, "Messages from %s include clock %" PRIx64 ", PTP port %u (%u so far from this address).",
                clock_private_info->ip, packet_clock_id, (unsigned int)stream->port, streams_so_far);
        }
        stream->packet_clock_id = packet_clock_id;
        if (announce != NULL) {
          stream->statistics_grandmaster_id = clock_private_info->last_grandmaster_id;
          stream->statistics_steps = ntohs(announce->announce.stepsRemoved);
          stream->statistics_steps_valid = 1;
        }
        if (accepted != 0) {
          if (message_type == Announce)
            stream->announces_received++;
          else if (message_type == Sync)
            stream->syncs_received++;
          else if (message_type == Follow_Up)
            stream->follow_ups_received++;
          else if (message_type == Signaling)
            stream->signalings_received++;
          else if (message_type == Management)
            stream->managements_received++;
          else
            stream->others_received++;
        }
      }
    }
  }
}

// Log the first Follow_Up from each address, once. The first Follow_Up from any address of a client
// is logged in the original form, and it also stops the wake-up of a silent clock.
void note_follow_up(int client_id, clock_source_private_data *clock_private_info) {
  client_record *client = &clients[client_id];
  if (clock_private_info->first_follow_up_logged == 0) {
    clock_private_info->first_follow_up_logged = 1;
    double seconds_since_monitoring_began =
        1.0 * (get_time_now() - clock_private_info->monitoring_start_time) / 1000000000;
    if (client->first_follow_up_seen == 0) {
      client->first_follow_up_seen = 1;
      debug(3,
            "First Follow_Up for client \"%s\" is from %s (%s), %.3f seconds after monitoring began.",
            get_client_name(client_id), clock_private_info->ip,
            clock_private_info->is_main_address != 0 ? "the main address" : "another address",
            seconds_since_monitoring_began);
    } else {
      debug(3, "First Follow_Up from %s (%s) for client \"%s\", %.3f seconds after monitoring began.",
            clock_private_info->ip,
            clock_private_info->is_main_address != 0 ? "the main address" : "another address",
            get_client_name(client_id), seconds_since_monitoring_began);
    }
  }
}

// Whether stream a has better clock information than stream b, by the order of IEEE Std 1588 for
// comparing clocks: priority1, class, accuracy, variance (which are in the quality), priority2,
// grandmaster identity and steps removed. The PTP port number, lowest first, settles the rest.
static int stream_is_better(const ptp_stream *a, const ptp_stream *b) {
  int better = 0;
  if (a->priority1 != b->priority1)
    better = a->priority1 < b->priority1;
  else if (a->quality != b->quality)
    better = a->quality < b->quality;
  else if (a->priority2 != b->priority2)
    better = a->priority2 < b->priority2;
  else if (a->grandmaster_id != b->grandmaster_id)
    better = a->grandmaster_id < b->grandmaster_id;
  else if (a->steps_removed != b->steps_removed)
    better = a->steps_removed < b->steps_removed;
  else
    better = a->port < b->port;
  return better;
}

// Choose the principal stream of an address: the one with the best clock information of those that
// have sent an Announce. Until one has, the principal is the first stream seen (see
// is_principal_port). The clock information for the address is then the principal's.
static void choose_principal(clock_source_private_data *record) {
  ptp_stream *best = NULL;
  unsigned int i;
  for (i = 0; i < MAX_PTP_STREAMS; i++) {
    ptp_stream *candidate = &record->streams[i];
    if ((candidate->in_use != 0) && (candidate->announce_seen != 0) &&
        ((best == NULL) || (stream_is_better(candidate, best) != 0)))
      best = candidate;
  }
  if (best != NULL) {
    if ((record->principal_valid == 0) || (record->principal_port != best->port)) {
      if (record->principal_valid != 0)
        debug(1, "The principal clock at %s is now PTP port %u, not %u.", record->ip,
              (unsigned int)best->port, (unsigned int)record->principal_port);
      record->principal_valid = 1;
      record->principal_port = best->port;
    }
    record->grandmasterIdentity = best->grandmaster_id;
    record->grandmasterPriority1 = best->priority1;
    record->grandmasterQuality = best->quality;
    record->grandmasterClass = (best->quality >> 24) & 0xff;
    record->grandmasterAccuracy = (best->quality >> 16) & 0xff;
    record->grandmasterVariance = best->quality & 0xffff;
    record->grandmasterPriority2 = best->priority2;
    record->stepsRemoved = best->steps_removed;
    record->clock_port_number = best->port;
  }
}

int is_principal_port(clock_source_private_data *record, uint16_t port) {
  if (record->principal_valid == 0) { // the first stream seen is the principal until there is better information
    if (stream_for_port(record, port) != NULL) {
      record->principal_valid = 1;
      record->principal_port = port;
    }
  }
  return (record->principal_valid != 0) && (record->principal_port == port);
}

void handle_announce(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                     __attribute__((unused)) uint64_t reception_time) {
  // debug_print_buffer(1, buf, (size_t) recv_len);
  // make way for the new time
  if ((size_t)recv_len >= sizeof(struct ptp_announce_message)) {
    struct ptp_announce_message *msg = (struct ptp_announce_message *)buf;

    uint64_t packet_clock_id = nctohl(&msg->header.clockIdentity[0]);
    uint64_t packet_clock_id_low = nctohl(&msg->header.clockIdentity[4]);
    packet_clock_id = packet_clock_id << 32;
    packet_clock_id = packet_clock_id + packet_clock_id_low;
    clock_private_info->clock_id = packet_clock_id;

    debug(3, "announcement seen from %" PRIx64 " at %s.", clock_private_info->clock_id,
          clock_private_info->ip);

    // only the main address is ever woken up, so only it counts Announces without Follow_Ups
    if ((clock_private_info->is_main_address != 0) &&
        (clock_private_info->announcements_without_followups <
         ANNOUNCEMENTS_BEFORE_WAKEUP + 2)) // don't keep going forever
      // a value of ANNOUNCEMENTS_BEFORE_WAKEUP + 1 means it's parked --
      // it has seen enough Announces, poked the clock and doesn't want to do any more.
      clock_private_info->announcements_without_followups++;

    uint64_t grandmaster_clock_id = nctohl(&msg->announce.grandmasterIdentity[0]);
    uint64_t grandmaster_clock_id_low = nctohl(&msg->announce.grandmasterIdentity[4]);
    grandmaster_clock_id = grandmaster_clock_id << 32;
    grandmaster_clock_id = grandmaster_clock_id + grandmaster_clock_id_low;
    uint32_t clockQuality = ntohl(msg->announce.grandmasterClockQuality);
    uint16_t stepsRemoved = ntohs(msg->announce.stepsRemoved);
    uint16_t sourcePortID = ntohs(msg->header.sourcePortID);

    // Keep the clock information from each PTP port. The principal stream is the one with the best
    // clock information, and the clock information for the address is the principal's.
    ptp_stream *stream = stream_for_port(clock_private_info, sourcePortID);
    if (stream != NULL) {
      stream->announce_seen = 1;
      stream->priority1 = msg->announce.grandmasterPriority1;
      stream->quality = clockQuality;
      stream->priority2 = msg->announce.grandmasterPriority2;
      stream->grandmaster_id = grandmaster_clock_id;
      stream->steps_removed = stepsRemoved;
      choose_principal(clock_private_info);
    }

    // Don't send the first Announce here, straight away -- the clock may already be sending Sync
    // messages, in which case it doesn't need to be woken up. If it really is silent, the
    // broadcasting_task will wake it after ANNOUNCEMENTS_BEFORE_WAKEUP Announces without a
    // Follow_Up.
  }
}

// Find the record of a PTP port's stream of messages from an address, making one if there is room.
// Returns NULL if there is no room.
ptp_stream *stream_for_port(clock_source_private_data *record, uint16_t port) {
  ptp_stream *found = NULL;
  unsigned int i;
  for (i = 0; i < MAX_PTP_STREAMS; i++) {
    if ((found == NULL) && (record->streams[i].in_use != 0) && (record->streams[i].port == port))
      found = &record->streams[i];
  }
  for (i = 0; i < MAX_PTP_STREAMS; i++) {
    if ((found == NULL) && (record->streams[i].in_use == 0)) {
      found = &record->streams[i];
      memset(found, 0, sizeof(ptp_stream));
      found->in_use = 1;
      found->port = port;
    }
  }
  return found;
}

// Note a message's sequence number, and log any messages that are missing before it.
// Sequence numbers are 16 bits and count up by one from each PTP port. A step of more than 1000 is
// taken to be a restart of the sender, not a loss of messages.
static void check_sequence(const char *kind, const char *ip, uint16_t port, int *seen,
                           uint16_t *last, unsigned int *missing, uint16_t sequence_id) {
  if (debug_level() >= 3) { // it is only for the log
    if (*seen != 0) {
      uint16_t step = (uint16_t)(sequence_id - *last);
      if ((step > 1) && (step <= 1000)) {
        *missing = *missing + (step - 1u);
        debug(3, "%u %s missing before sequence number %u from %s, PTP port %u.", step - 1u, kind,
              (unsigned int)sequence_id, ip, (unsigned int)port);
      } else if (step > 1000) {
        debug(3, "The %s sequence number from %s, PTP port %u, went from %u to %u.", kind, ip,
              (unsigned int)port, (unsigned int)*last, (unsigned int)sequence_id);
      }
    }
    *seen = 1;
    *last = sequence_id;
  }
}

// The timing is taken from the arrival of a Sync, not of its Follow_Up: a Follow_Up is sent after
// its Sync, so its arrival is later by an amount that varies. A Sync is paired with the Follow_Up that
// has the same PTP port and sequence number. Only the principal PTP port of an address is timed.
// Returns 1 and sets *sync_time if the Sync for this Follow_Up has arrived.
int sync_time_for_follow_up(clock_source_private_data *clock_private_info, char *buf, ssize_t recv_len,
                            uint64_t *sync_time) {
  int response = 0;
  if ((recv_len >= 0) && ((size_t)recv_len >= sizeof(struct ptp_follow_up_message))) {
    struct ptp_common_message_header *header = (struct ptp_common_message_header *)buf;
    if ((clock_private_info->sync_time_valid != 0) &&
        (clock_private_info->sync_time_port == ntohs(header->sourcePortID)) &&
        (clock_private_info->sync_time_sequence_id == ntohs(header->sequenceId))) {
      *sync_time = clock_private_info->sync_time;
      clock_private_info->sync_time_valid = 0; // a Sync is used once
      response = 1;
    } else {
      debug(3, "No Sync from %s, PTP port %u, for Follow_Up %u -- not used for timing.", clock_private_info->ip,
            (unsigned int)ntohs(header->sourcePortID), (unsigned int)ntohs(header->sequenceId));
    }
  }
  return response;
}

void handle_sync(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                 uint64_t reception_time) {
  /*
    // diagnostic -- decide whether to delay the processing of the follow_up to simulate a noisy
    network if (drand48() < 0.015) {
      // generate a random delay between 10 and 3500 milliseconds
      int delay = (int)((3000 - 60) * drand48()) + 60;
      debug(1,"Delay sync processing by %u milliseconds.", delay);
      usleep(delay * 1000);
      reception_time = get_time_now();
    }
  */

  if (clock_private_info->clock_id == 0) {
    debug(3, "Sync received before announcement -- discarded.");
  } else {
    if ((recv_len >= 0) && ((size_t)recv_len >= sizeof(struct ptp_sync_message))) {
      // debug_print_buffer(1, buf, recv_len);
      struct ptp_sync_message *msg = (struct ptp_sync_message *)buf;

      // clang-format off
      
      // actually the precision timestamp needs to be corrected by the Follow_Up Correction_Field contents.
      // According to IEEE Std 802.1AS-2020, paragraph 11.4.4.2.1:
      /*
      The value of the preciseOriginTimestamp field is the sourceTime of the ClockMaster entity of the Grandmaster PTP Instance,
      when the associated Sync message was sent by that Grandmaster PTP Instance, with any fractional nanoseconds truncated (see 10.2.9).
      The sum of the correctionFields in the Follow_Up and associated Sync messages, added to the preciseOriginTimestamp field of the Follow_Up message,
      is the value of the synchronized time corresponding to the syncEventEgressTimestamp at the PTP Instance that sent the associated Sync message,
      including any fractional nanoseconds.
      */

      // clang-format on

      int64_t correction_field = ntoh64(msg->header.correctionField);

      if (correction_field != 0)
        debug(1, "Sync correction field is non-zero: %" PRId64 " ns.", correction_field);

      correction_field = correction_field / 65536; // might be signed

      // Syncs from the main address that have disappeared, and are back, are logged
      if ((clock_private_info->is_main_address != 0) && (debug_level() >= 1)) {
        if ((clock_private_info->syncs_disappeared != 0) && (clock_private_info->last_sync_arrival_time != 0)) {
          debug(1, "Syncs from %s are back.", clock_private_info->ip);
          debug(1, "There were none for %.3f seconds.",
                1e-9 * (double)(reception_time - clock_private_info->last_sync_arrival_time));
          clock_private_info->syncs_disappeared = 0;
          clock_private_info->offset_change_pending = 1;
        }
        clock_private_info->last_sync_arrival_time = reception_time;
      }

      // remember when it arrived, for its Follow_Up
      clock_private_info->sync_time = reception_time;
      clock_private_info->sync_time_port = ntohs(msg->header.sourcePortID);
      clock_private_info->sync_time_sequence_id = ntohs(msg->header.sequenceId);
      clock_private_info->sync_time_valid = 1;

      if (debug_level() >= 3) { // the sequence numbers are only checked for the log
        ptp_stream *stream = stream_for_port(clock_private_info, ntohs(msg->header.sourcePortID));
        if (stream != NULL)
          check_sequence("Syncs", clock_private_info->ip, stream->port, &stream->sync_seen,
                         &stream->last_sync_sequence_id, &stream->syncs_missing,
                         ntohs(msg->header.sequenceId));
      }
    } else {
      debug(1, "Sync message is too small to be valid.");
    }
  }
}

// A grandmaster clock that has slowed or stopped is detected from the Follow_Ups themselves.
// The offset (the grandmaster's time less ours) changes by (rate - 1) times the elapsed time, so
// over a window of CLOCK_SLOWED_WINDOW the grandmaster's clock has advanced by only a fraction
// of the elapsed time if it has slowed, and by none of it if it has stopped.
// The limit is far beyond the jitter seen at the end of a window, which is no more than a
// fraction of a second, and far beyond any crystal's error.
// An offset that changed by more than the elapsed time is a different clock, not a slow one.
// Returns 1 and sets *rate (grandmaster seconds per local second) if the clock has slowed.
#define CLOCK_SLOWED_WINDOW 4000000000L // nanoseconds
#define CLOCK_SLOWED_LIMIT 0.80         // slower than this is "slowed"
#define CLOCK_SLOWED_FLOOR -0.1         // lower than this is a different clock
int clock_has_slowed(clock_source_private_data *record, uint64_t reception_time, uint64_t offset,
                     double *rate) {
  int response = 0;
  if ((record->slow_ref_valid == 0) || (record->slow_ref_grandmaster != record->grandmasterIdentity)) {
    record->slow_ref_valid = 1;
    record->slow_ref_grandmaster = record->grandmasterIdentity;
    record->slow_ref_time = reception_time;
    record->slow_ref_offset = (int64_t)offset;
  } else {
    int64_t elapsed = (int64_t)(reception_time - record->slow_ref_time);
    if (elapsed >= CLOCK_SLOWED_WINDOW) {
      double ratio = 1.0 + (double)((int64_t)offset - record->slow_ref_offset) / (double)elapsed;
      // a window much longer than expected means the Follow_Ups stopped for a while, so no judgement
      if ((elapsed <= 3 * CLOCK_SLOWED_WINDOW) && (ratio >= CLOCK_SLOWED_FLOOR) &&
          (ratio < CLOCK_SLOWED_LIMIT)) {
        *rate = ratio;
        response = 1;
      }
      record->slow_ref_time = reception_time;
      record->slow_ref_offset = (int64_t)offset;
    }
  }
  return response;
}

// A Signaling message is not acted on, but its TLVs are logged, at debug level 3, when the first
// one is seen from an address and whenever its contents change, to see what a sender signals --
// for example, whether it asks for a message interval to change before it goes quiet.
// It is a Signaling header, a target port identity (10 bytes) and then TLVs, each of which is
// a type (2 bytes), a length (2 bytes) and that many bytes. An organization-specific TLV (type 3)
// begins with a 3-byte organization id and a 3-byte subtype. For IEEE 802.1AS (00-80-C2), the
// subtypes are 2 (message interval request), 4 (gPTP capable) and 5 (gPTP capable message
// interval request). The interval fields are as I understand 802.1AS; the data is logged in hex too.
void handle_signaling(char *buf, ssize_t recv_len, clock_source_private_data *record) {
  const ssize_t first_tlv = 44;
  if ((debug_level() >= 1) && (recv_len >= first_tlv + 4)) { // it is all for the log
    size_t body_length = (size_t)(recv_len - first_tlv);
    size_t compared = body_length < sizeof(record->last_signaling) ? body_length
                                                                    : sizeof(record->last_signaling);
    if ((record->signaling_seen == 0) || (record->last_signaling_length != (int)compared) ||
        (memcmp(record->last_signaling, buf + first_tlv, compared) != 0)) {
      record->signaling_seen = 1;
      record->last_signaling_length = (int)compared;
      memcpy(record->last_signaling, buf + first_tlv, compared);
      static int signaling_header_logged = 0;
      if (signaling_header_logged == 0) {
        debug(3, "Signaling TLV: Type  Organization  Subtype  Length  Data                                                  Address");
        signaling_header_logged = 1;
      }
      size_t position = (size_t)first_tlv;
      while (position + 4 <= (size_t)recv_len) {
        const uint8_t *tlv = (const uint8_t *)buf + position;
        unsigned int tlv_type = ((unsigned int)tlv[0] << 8) | tlv[1];
        size_t tlv_length = ((size_t)tlv[2] << 8) | tlv[3];
        size_t available = (size_t)recv_len - position - 4;
        size_t value_length = tlv_length < available ? tlv_length : available;
        char organization_text[16] = "-";
        char subtype_text[16] = "-";
        const uint8_t *data = tlv + 4;
        size_t data_length = value_length;
        int organization_is_ieee_802_1as = 0;
        unsigned int subtype = 0;
        if ((tlv_type == 3) && (value_length >= 6)) {
          snprintf(organization_text, sizeof(organization_text), "%02x-%02x-%02x", data[0], data[1],
                   data[2]);
          subtype = ((unsigned int)data[3] << 16) | ((unsigned int)data[4] << 8) | data[5];
          snprintf(subtype_text, sizeof(subtype_text), "%u", subtype);
          organization_is_ieee_802_1as = (data[0] == 0x00) && (data[1] == 0x80) && (data[2] == 0xC2);
          data = data + 6;
          data_length = value_length - 6;
        }
        debug(3, "Signaling TLV: 0x%04x %-12s %7s %7zu  %-52s  %s", tlv_type, organization_text,
              subtype_text, tlv_length, hex_string((void *)data, data_length),
              record->ip);
        if ((organization_is_ieee_802_1as != 0) && (data_length >= 4)) {
          if (subtype == 2) {
            debug(3, "Message interval request: link delay %d, time sync %d, announce %d (127 means stop sending).",
                  (int)(int8_t)data[0], (int)(int8_t)data[1], (int)(int8_t)data[2]);
            // At the main address, this has been seen about a second and a half before a grandmaster
            // change, so it is logged at level 1. The time sync interval is a power of two seconds.
            if (record->is_main_address != 0) {
              int sync_interval = (int)(int8_t)data[1];
              if (sync_interval == 127) {
                debug(1, "Signaling from %s asks for Sync messages to stop.", record->ip);
              } else if (sync_interval == 126) {
                debug(1, "Signaling from %s asks for the initial Sync interval.", record->ip);
              } else if (sync_interval != -128) {
                double seconds = 1.0;
                int power = sync_interval;
                while (power > 0) {
                  seconds = seconds * 2.0;
                  power = power - 1;
                }
                while (power < 0) {
                  seconds = seconds / 2.0;
                  power = power + 1;
                }
                debug(3, "Signaling from %s asks for a Sync interval of %.3f seconds.", record->ip,
                      seconds);
              }
            }
          } else if (subtype == 4)
            debug(3, "gPTP capable: message interval %d.", (int)(int8_t)data[0]);
          else if (subtype == 5)
            debug(3, "gPTP capable message interval request: %d (127 means stop sending).",
                  (int)(int8_t)data[0]);
        }
        position = position + 4 + tlv_length;
      }
    }
  }
}

void handle_follow_up(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                      int client_id, uint64_t reception_time) {
  // The same Follow_Up on the wire is offered to every client that has this
  // clock in its own timing peer group; each keeps its own smoothing state and
  // writes its own shared memory interface.
  client_record *client = &clients[client_id];
  if (clock_private_info->clock_id == 0) {
    debug(3, "Follow_Up received before announcement -- discarded.");
  } else {
    clock_private_info->announcements_without_followups = 0;
    if ((recv_len >= 0) && ((size_t)recv_len >= sizeof(struct ptp_follow_up_message))) {
      // debug_print_buffer(1, buf, recv_len);
      struct ptp_follow_up_message *msg = (struct ptp_follow_up_message *)buf;
      if (debug_level() >= 3) { // the sequence numbers are only checked for the log
        ptp_stream *stream = stream_for_port(clock_private_info, ntohs(msg->header.sourcePortID));
        if (stream != NULL)
          check_sequence("Follow_Ups", clock_private_info->ip, stream->port, &stream->follow_up_seen,
                         &stream->last_follow_up_sequence_id, &stream->follow_ups_missing,
                         ntohs(msg->header.sequenceId));
      }
      uint16_t seconds_hi = nctohs(&msg->follow_up.preciseOriginTimestamp[0]);
      uint32_t seconds_low = nctohl(&msg->follow_up.preciseOriginTimestamp[2]);
      uint32_t nanoseconds = nctohl(&msg->follow_up.preciseOriginTimestamp[6]);
      uint64_t preciseOriginTimestamp = seconds_hi;
      preciseOriginTimestamp = preciseOriginTimestamp << 32;
      preciseOriginTimestamp = preciseOriginTimestamp + seconds_low;
      preciseOriginTimestamp = preciseOriginTimestamp * 1000000000L;
      preciseOriginTimestamp = preciseOriginTimestamp + nanoseconds;

      // update our sample information
      int grandmasterClockIsStopped = 0;
      if ((clock_private_info->previous_preciseOriginTimestamp == preciseOriginTimestamp) &&
          (clock_private_info->clock_id == clock_private_info->grandmasterIdentity)) {
        clock_private_info->identical_previous_preciseOriginTimestamp_count++;
        grandmasterClockIsStopped = 1;
        if (clock_private_info->identical_previous_preciseOriginTimestamp_count == 8 * 60) {
          int64_t duration_of_mastership =
              reception_time - clock_private_info->mastership_start_time;
          if (clock_private_info->mastership_start_time == 0)
            duration_of_mastership = 0;
          debug(2,
                "Clock %" PRIx64 "'s grandmaster clock has stopped after %f seconds of mastership.",
                clock_private_info->clock_id, 0.000000001 * duration_of_mastership);
          int64_t wait_limit = 62;
          wait_limit = wait_limit * 1000000000;
          // only try to restart a grandmaster clock on the clock itself.
          if ((duration_of_mastership <= wait_limit) &&
              (clock_private_info->is_main_address != 0) &&
              (clock_private_info->clock_id == clock_private_info->grandmasterIdentity)) {
            debug(2,
                  "Attempt to start a stopped clock %" PRIx64 ", at follow_up_number %u at IP %s.",
                  clock_private_info->clock_id, clock_private_info->follow_up_number,
                  clock_private_info->ip);
            send_awakening_announcement_sequence(
                clock_private_info->clock_id, clock_private_info->ip, clock_private_info->family,
                clock_private_info->grandmasterPriority1, clock_private_info->grandmasterPriority2);
          }
        }
      } else {
        clock_private_info->identical_previous_preciseOriginTimestamp_count = 0;
      }


      // clang-format off
      
      // actually the precision timestamp needs to be corrected by the Follow_Up Correction_Field contents.
      // According to IEEE Std 802.1AS-2020, paragraph 11.4.4.2.1:
      /*
      The value of the preciseOriginTimestamp field is the sourceTime of the ClockMaster entity of the Grandmaster PTP Instance,
      when the associated Sync message was sent by that Grandmaster PTP Instance, with any fractional nanoseconds truncated (see 10.2.9).
      The sum of the correctionFields in the Follow_Up and associated Sync messages, added to the preciseOriginTimestamp field of the Follow_Up message,
      is the value of the synchronized time corresponding to the syncEventEgressTimestamp at the PTP Instance that sent the associated Sync message,
      including any fractional nanoseconds.
      */

      // clang-format on

      int64_t correction_field = ntoh64(msg->header.correctionField);

      // debug(1," Check ntoh64: in: %" PRIx64 ", out: %" PRIx64 ".", msg->header.correctionField,
      // correction_field);

      correction_field = correction_field / 65536; // might be signed
      uint64_t correctedPreciseOriginTimestamp = preciseOriginTimestamp + correction_field;
      
      preciseOriginTimestamp = correctedPreciseOriginTimestamp;

      if (clock_private_info->follow_up_number < 100)
        clock_private_info->follow_up_number++;

      // if (clock_private_info->announcements_without_followups < 4) // if we haven't signalled
      // already
      clock_private_info->announcements_without_followups = 0; // we've seen a followup

      debug(3, "FOLLOWUP from %" PRIx64 ", %s.", clock_private_info->clock_id,
            &clock_private_info->ip);
      uint64_t offset = correctedPreciseOriginTimestamp - reception_time;
      if (clock_private_info->is_main_address != 0) {
        if (clock_private_info->offset_change_pending != 0) {
          // the Syncs came back (see handle_sync), and this is the first sample since
          if (clock_private_info->previous_offset != 0)
            debug(3, "The clock offset changed by %.3f milliseconds in that time.",
                  1e-6 * (double)((int64_t)(offset - clock_private_info->previous_offset)));
          clock_private_info->offset_change_pending = 0;
        }
        // this only logs: nothing is done about a slowed or stopped clock
        double slowed_rate = 0.0;
        if (debug_level() < 1) {
          // nothing is logged, so nothing is checked
        } else if (clock_has_slowed(clock_private_info, reception_time, offset, &slowed_rate) != 0) {
          debug(1, "The clock at %s has slowed or stopped.", clock_private_info->ip);
          debug(1, "It advanced %.3f seconds in each second of ours.", slowed_rate);
          debug(1, client->clock_is_active != 0 ? "The client is active." : "The client is not active.");
          clock_private_info->slow_reported = 1;
        } else if ((clock_private_info->slow_reported != 0) &&
                   (clock_private_info->slow_ref_time == reception_time)) {
          debug(1, "The clock at %s is running at normal speed again.", clock_private_info->ip);
          clock_private_info->slow_reported = 0;
        }
      }

      int64_t jitter = 0;

      int64_t time_since_previous_offset = 0;
      uint64_t smoothed_offset = offset;

      // This is a bit hacky.
      // Basically, the idea is that if the grandmaster has changed, then acceptance checking and
      // smoothing should start as it it's a new clock. This is because the
      // correctedPreciseOriginTimestamp, which is part of the data that is being smoothed, refers
      // to the grandmaster, so when the grandmaster changes any previous calculations are no
      // longer valid. The hacky bit is to signal this condition by zeroing the
      // previous_offset_time.
      if (clock_private_info->previous_offset_grandmaster !=
          clock_private_info->grandmasterIdentity) {
        clock_private_info->previous_offset_time = 0;
        if (clock_private_info->previous_offset_grandmaster == 0) {
          debug(3, "grandmaster is %" PRIx64 ".", clock_private_info->grandmasterIdentity);
        } else {
          // logged at level 1 for the main address, and at level 2 for the others
          debug(clock_private_info->is_main_address != 0 ? 1 : 2,
                "The grandmaster has changed from %" PRIx64 " to %" PRIx64 ".",
                clock_private_info->previous_offset_grandmaster,
                clock_private_info->grandmasterIdentity);
          // calculate the difference between offsets using the smoothed previous offset
          int64_t alternative_new_to_old_clock_offset = clock_private_info->previous_offset - offset;
          debug(3, "alternative_new_to_old_clock_offset offset is %" PRId64 " ns, %.6f sec.", alternative_new_to_old_clock_offset, alternative_new_to_old_clock_offset * 1E-9);
          // calculate the difference in the clocks
          int64_t difference_in_reception_times = reception_time - clock_private_info->previous_sync_reception_time;
          // debug(1, "difference in reception times: %" PRId64 ", %.3f sec.", difference_in_reception_times, difference_in_reception_times * 1e-9);
          int64_t new_to_old_clock_offset = clock_private_info->previous_preciseOriginTimestamp - (preciseOriginTimestamp - difference_in_reception_times);
          clock_private_info->grandmasterChangeOffset = alternative_new_to_old_clock_offset;
          clock_private_info->last_grandmaster_jump = -alternative_new_to_old_clock_offset;
          clock_private_info->last_grandmaster_jump_valid = 1;
          clock_private_info->last_grandmaster_jump_interval = (int64_t)difference_in_reception_times;
          clock_private_info->tlv_log_pending = 3;
          // logged as a table row; the header is logged once, before the first row
          static int grandmaster_change_header_logged = 0;
          if (grandmaster_change_header_logged == 0) {
            debug(3, "Grandmaster change: Clock ID         Old Grandmaster  New Grandmaster  Offset Change (s)  Address");
            grandmaster_change_header_logged = 1;
          }
          debug(3, "Grandmaster change: %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %17.6f  %s",
                clock_private_info->clock_id, clock_private_info->previous_offset_grandmaster,
                clock_private_info->grandmasterIdentity,
                1e-9 * clock_private_info->last_grandmaster_jump, clock_private_info->ip);
          debug(3, "new_to_old offset is %" PRId64 " ns, %.6f sec.", clock_private_info->grandmasterChangeOffset, clock_private_info->grandmasterChangeOffset * 1E-9);
          debug(3, "alternative-to-standard difference is %" PRId64 " ns, %.6f sec.", alternative_new_to_old_clock_offset - new_to_old_clock_offset, (alternative_new_to_old_clock_offset - new_to_old_clock_offset) * 1E-9);
          
          // pretend
          clock_private_info->previous_offset_time = clock_private_info->previous_sync_reception_time;
          clock_private_info->previous_offset = offset;
        }
      }
      
      
      // debug(1, "previous precise origin timestamp: %" PRIu64 ", present precise origin timestamp: %" PRIu64 ", difference: %" PRIu64 ".", clock_private_info->previous_preciseOriginTimestamp, preciseOriginTimestamp,  preciseOriginTimestamp - clock_private_info->previous_preciseOriginTimestamp);
      clock_private_info->previous_preciseOriginTimestamp = preciseOriginTimestamp;

      // Do acceptance checking and smoothing.

      // Positive changes in the offset are much more likely to be
      // legitimate, since they could only occur due to a shorter
      // propagation time or less of a delay sending or receiving the packet.
      // When the clock is new, we give preferential weighting to
      // positive changes in the offset to allow the clock to sync up quickly.

      // If the new offset is greater, by any amount, than the old offset,
      // or if it is less by up to the clamping_limit, accept it.

      // This seems to be quite stable

      if (client->reset_clock_smoothing == 0) {

        if (clock_private_info->previous_offset_time != 0) {
          time_since_previous_offset = reception_time - clock_private_info->previous_offset_time;
          jitter = offset - clock_private_info->previous_offset;
          if (statistics_requested != 0) { // the estimate is only for the statistics
            int64_t absolute_jitter = (jitter < 0) ? -jitter : jitter;
            clock_private_info->jitter_estimate +=
                (absolute_jitter - clock_private_info->jitter_estimate) / 16;
          }
        }

        // We take any positive or a limited negative jitter as a sync event in
        // a continuous synchronisation sequence.

        // The full value of a positive offset jitter is accepted for a
        // number of follow_ups at the start.
        // After that, the weight of the jitter is reduced.
        // Follow-ups don't always come in at 125 ms intervals, especially after a discontinuity
        // Delays makes the offsets smaller than they should be, which is quickly
        // allowed for.

        const int64_t clamping_limit = -2500000; // nanoseconds

        int64_t mastership_time = reception_time - clock_private_info->mastership_start_time;
        if (clock_private_info->mastership_start_time == 0)
          mastership_time = 0;

        //          if ((clock_private_info->previous_offset_time != 0) &&
        //          (clock_private_info->identical_previous_preciseOriginTimestamp_count <= 1)) {
        if (clock_private_info->previous_offset_time != 0) {
          if (jitter < 0) {
            int64_t clamped_jitter = jitter;
            if (clamped_jitter < clamping_limit) {
              clamped_jitter = clamping_limit; // 0 means ignore a clamped value completely
            }
            // if (mastership_time < 1000000000) // at the beginning, if jitter is negative
            //   smoothed_offset = clock_private_info->previous_offset + clamped_jitter / 16;
            // else

            // ignore negative jitter at first...
            smoothed_offset = clock_private_info->previous_offset;
            if (mastership_time > 1000000000)
              smoothed_offset += clamped_jitter / 256; // later, if jitter is negative
          } else if (mastership_time < 1000000000) {   // at the beginning
            smoothed_offset =
                clock_private_info->previous_offset +
                jitter /
                    1; // at the beginning, if jitter is positive -- accept positive changes quickly
          } else {
            smoothed_offset =
                clock_private_info->previous_offset + jitter / 16; // later, if jitter is positive
          }
        } else {
          if (clock_private_info->previous_offset_time == 0)
            debug(3, "Clock %" PRIx64 " record (re)starting at %s.", clock_private_info->clock_id,
                  clock_private_info->ip);
          else
            debug(2,
                  "Timing discontinuity on clock %" PRIx64
                  " at %s: time_since_previous_offset: %.3f seconds%s.",
                  clock_private_info->clock_id, clock_private_info->ip,
                  0.000000001 * time_since_previous_offset,
                  grandmasterClockIsStopped != 0 ? ", grandmaster clock stopped" : "");
          smoothed_offset = offset;
          // clock_private_info->follow_up_number = 0;
          clock_private_info->mastership_start_time =
              reception_time; // mastership is reset to this time...
        }

        int64_t delta = smoothed_offset - offset;
        debug(3,
              "Clock %" PRIx64 ", grandmaster %" PRIx64 ". Offset: %" PRIx64
              ", smoothed offset: %" PRIx64
              ". Smoothed Offset - Offset: %10.3f. Raw Precise Origin Timestamp: %" PRIx64
              "%s correction_field: %" PRIx64
              ". Time since previous offset: %8.3f milliseconds. ID: %5u, Follow_Up Number: "
              "%u. Source: %s",
              clock_private_info->clock_id, clock_private_info->grandmasterIdentity, offset,
              smoothed_offset, 0.000001 * delta, preciseOriginTimestamp,
              client->clock_is_active != 0 ? ". " : "*.", correction_field,
              0.000001 * time_since_previous_offset, ntohs(msg->header.sequenceId),
              clock_private_info->follow_up_number, clock_private_info->ip);
        // Only the main address provides timing information. Any other address is just timed, so
        // that the timing can be compared with the main address's.
        if (clock_private_info->is_main_address != 0) {
          if (client->clock_is_active) {
            update_master_clock_info(client_id, clock_private_info->grandmasterIdentity,
                                     (const char *)&clock_private_info->ip, reception_time,
                                     smoothed_offset,
                                     clock_private_info->grandmasterChangeOffset,
                                     clock_private_info->mastership_start_time);
          } else {
            // this client's SMI may have obsolete stuff in it
            update_master_clock_info(client_id, 0, NULL, 0, 0, 0, 0);
          }
        }

        clock_private_info->previous_offset = smoothed_offset;
        clock_private_info->previous_offset_time = reception_time;

      } else {
        // the main address clears the request; any other address leaves it for the main address
        if (clock_private_info->is_main_address != 0)
          client->reset_clock_smoothing = 0;
        clock_private_info->mastership_start_time = 0;
        clock_private_info->previous_offset = 0;
        clock_private_info->previous_offset_time =
            0; // so that the first non-stopped sample will be taken as the first one in a sequence
      }

      clock_private_info->previous_offset_grandmaster = clock_private_info->grandmasterIdentity;

      // now do some quick calculations on the possible "Universal Time"
      // debug_print_buffer(1, "", buf, recv_len);

      uint8_t *tlv = (uint8_t *)&msg->follow_up.tlvs[0];
      size_t consumed = (size_t)(tlv - (uint8_t *)buf); // bytes already used before this TLV

      // Follow_Up Information TLV (IEEE 802.1AS Table 11-11) layout, relative to tlv:
      //   0  tlvType              (2 bytes) -- must be 0x0003 (ORGANIZATION_EXTENSION)
      //   2  lengthField          (2 bytes) -- length of everything from organizationId onward
      //   4  organizationId       (3 bytes) -- must be 00:80:C2 for the standard TLV
      //   7  organizationSubType  (3 bytes) -- must be 1
      //  10  cumulativeScaledRateOffset (4 bytes)
      //  14  gmTimeBaseIndicator  (2 bytes)
      //  16  lastGmPhaseChange    (12 bytes)
      //  28  scaledLastGmFreqChange (4 bytes)
      // Minimum lengthField for all of the above = 28.

      const size_t kTlvHeaderLen = 4;   // tlvType + lengthField
      const size_t kMinValueLen = 28;   // orgId..scaledLastGmFreqChange

      if ((size_t)recv_len < consumed + kTlvHeaderLen) {
        debug(2, "FollowUp TLV truncated -- no room for TLV header (recv_len %zd, consumed %zu).",
              recv_len, consumed);
      } else {
        uint16_t tlvType = (uint16_t)((tlv[0] << 8) | tlv[1]);
        uint16_t tlvLen = (uint16_t)((tlv[2] << 8) | tlv[3]);

        if ((size_t)recv_len < consumed + kTlvHeaderLen + tlvLen) {
          debug(2,
                "FollowUp TLV truncated -- declared length %u exceeds packet (recv_len %zd, "
                "consumed %zu).",
                tlvLen, recv_len, consumed);
        } else if (tlvType != 0x0003 || tlvLen < kMinValueLen) {
          debug(2, "FollowUp TLV is not a usable Follow_Up Information TLV (type 0x%04x, len %u).",
                tlvType, tlvLen);
        } else {
          // type is 3, ORGANIZATION_EXTENSION , Table 52, IEEE 2019
          uint8_t *val = tlv + kTlvHeaderLen; // start of organizationId

          uint32_t organizationId = ((uint32_t)val[0] << 16) | ((uint32_t)val[1] << 8) | val[2];
          uint32_t organizationSubType =
              ((uint32_t)val[3] << 16) | ((uint32_t)val[4] << 8) | val[5];

          if (organizationId != 0x0080C2 || organizationSubType != 1) {
            debug(2,
                  "TLV has an Organization Extension format but isn't the standard 802.1AS "
                  "Follow_Up Information TLV (orgId 0x%06x, subType %u).",
                  organizationId, organizationSubType);
          } else {
            uint32_t cumulativeScaledRateOffset =
                ((uint32_t)val[6] << 24) | ((uint32_t)val[7] << 16) | ((uint32_t)val[8] << 8) |
                val[9];
            uint16_t gmTimeBaseIndicator = (uint16_t)((val[10] << 8) | val[11]);
            uint8_t *lastGmPhaseChange = val + 12; // 12-byte field
            uint64_t lpt = nctoh64(lastGmPhaseChange + 4); // low 64 bits, as before
            uint32_t scaledLastGmFreqChange = ((uint32_t)val[24] << 24) |
                                               ((uint32_t)val[25] << 16) |
                                               ((uint32_t)val[26] << 8) | val[27];

            // This is only used in the debug output below. Don't read beyond the end of the
            // packet that was actually received -- the rest of the buffer is stale.
            const size_t kLastTlvClockOffset = 86;
            uint64_t last_tlv_clock = 0;
            if ((size_t)recv_len >= kLastTlvClockOffset + sizeof(uint64_t))
              last_tlv_clock = nctoh64((uint8_t *)buf + kLastTlvClockOffset);
            uint64_t huh = offset - lpt;

            debug_print_buffer(2, clock_private_info->ip, buf, (size_t)recv_len);
            debug(3,
                  "Clock ID: %" PRIx64 ", %" PRIx64 ", %s, Origin: %016" PRIx64 ", LPT: %016" PRIx64
                  ", Offset: %016" PRIx64 ", Universal Offset: %016" PRIx64 ", packet length: %zd.",
                  clock_private_info->clock_id, last_tlv_clock, hex_string(lastGmPhaseChange, 12),
                  preciseOriginTimestamp, lpt, offset, huh, recv_len);

            // Log the TLV when it is first seen, whenever the time base indicator changes, and for
            // the first few after the grandmaster changes, with the change in the offset that was
            // measured when the grandmaster last changed, for comparison. (The phase change itself
            // is not what triggers logging, in case a sender puts something that always changes in
            // it.) The phase change is a signed 96-bit number of nanoseconds scaled by 2^16, shown
            // here in seconds.
            if ((clock_private_info->tlv_seen == 0) ||
                (clock_private_info->last_gm_time_base_indicator != gmTimeBaseIndicator) ||
                (clock_private_info->tlv_log_pending > 0)) {
              int first_after_change = (clock_private_info->tlv_log_pending == 3);
              if (clock_private_info->tlv_log_pending > 0)
                clock_private_info->tlv_log_pending--;
              int32_t phase_high = (int32_t)(((uint32_t)lastGmPhaseChange[0] << 24) |
                                             ((uint32_t)lastGmPhaseChange[1] << 16) |
                                             ((uint32_t)lastGmPhaseChange[2] << 8) |
                                             (uint32_t)lastGmPhaseChange[3]);
              double phase_seconds =
                  ((double)phase_high * 18446744073709551616.0 + (double)lpt) / 65536.0 * 1e-9;
              if ((first_after_change != 0) && (clock_private_info->is_main_address != 0) &&
                  (clock_private_info->last_grandmaster_jump_valid != 0)) {
                // compare what we measured with what the sender says, one short sentence per line
                double measured = 1e-9 * clock_private_info->last_grandmaster_jump;
                double interval = 1e-9 * clock_private_info->last_grandmaster_jump_interval;
                debug(3, "The grandmaster changed at %s.", clock_private_info->ip);
                debug(3, "We measured the difference in the clocks as %.6f s.", measured);
                if (phase_seconds == 0.0) {
                  debug(3, "The sender gave no phase change.");
                } else {
                  double divergence = measured - phase_seconds;
                  debug(3, "The sender gave a phase change of %.6f s.", phase_seconds);
                  debug(3, "The two differ by %.6f s.", divergence);
                  if (divergence >= -0.25 && divergence <= 0.25)
                    debug(3, "That is close.");
                  else
                    debug(3, "That is not close.");
                }
                // the rate fields cannot give the difference, but they limit how far the clocks
                // can drift apart between the two samples that we used
                double rate_ppm = 1e6 * (double)(int32_t)cumulativeScaledRateOffset / 2199023255552.0;
                double freq_ppm = 1e6 * (double)(int32_t)scaledLastGmFreqChange / 2199023255552.0;
                double ppm = (rate_ppm < 0 ? -rate_ppm : rate_ppm);
                if (freq_ppm > ppm)
                  ppm = freq_ppm;
                if (-freq_ppm > ppm)
                  ppm = -freq_ppm;
                if (ppm == 0.0) {
                  debug(3, "The sender gave no rate information.");
                } else {
                  debug(3, "Our two samples were %.3f s apart.", interval);
                  debug(3, "At the sender's rates, the clocks could drift %.1f microseconds in that time.",
                        ppm * interval);
                }
              }
              int nothing_there = (gmTimeBaseIndicator == 0) && (scaledLastGmFreqChange == 0) &&
                                  (cumulativeScaledRateOffset == 0);
              for (int i = 0; i < 12; i++)
                nothing_there = nothing_there && (lastGmPhaseChange[i] == 0);
              if (nothing_there != 0) {
                // say so once at first sight and once after a grandmaster change, not every time
                if ((clock_private_info->tlv_seen == 0) || (first_after_change != 0))
                  debug(3, "Follow_Up TLV: nothing of interest from %s, grandmaster %" PRIx64
                           " -- all its fields are zero.",
                        clock_private_info->ip, clock_private_info->grandmasterIdentity);
              } else {
              char jump_text[32] = "-";
              if (clock_private_info->last_grandmaster_jump_valid != 0)
                snprintf(jump_text, sizeof(jump_text), "%.6f",
                         1e-9 * clock_private_info->last_grandmaster_jump);
              static int tlv_header_logged = 0;
              if (tlv_header_logged == 0) {
                debug(3, "Follow_Up TLV: Grandmaster      Time Base  Phase Change (s)   Freq Change   Rate Offset GM Jump (s)  Seen   Address");
                tlv_header_logged = 1;
              }
              debug(3, "Follow_Up TLV: %016" PRIx64 " %9u %17.6f   0x%08x    0x%08x %12s  %-6s %s",
                    clock_private_info->grandmasterIdentity, gmTimeBaseIndicator, phase_seconds,
                    scaledLastGmFreqChange, cumulativeScaledRateOffset, jump_text,
                    clock_private_info->tlv_seen == 0 ? "first" : "again", clock_private_info->ip);
              }
              clock_private_info->tlv_seen = 1;
              clock_private_info->last_gm_time_base_indicator = gmTimeBaseIndicator;
              memcpy(clock_private_info->last_gm_phase_change, lastGmPhaseChange, 12);
            }

            debug(3,
                  "Follow_Up Information TLV -- "
                  "cumulativeScaledRateOffset: 0x%08x, "
                  "gmTimeBaseIndicator: %u, "
                  "lastGmPhaseChange: %s, "
                  "scaledLastGmFreqChange: 0x%08x.\n",
                  cumulativeScaledRateOffset,
                  gmTimeBaseIndicator,
                  hex_string(lastGmPhaseChange, 12),
                  scaledLastGmFreqChange);
          }
        }
      }

    } else {
      debug(2, "Follow_Up message is too small to be valid.");
    }
  }
  clock_private_info->previous_sync_reception_time = reception_time;
}
