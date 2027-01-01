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

void handle_control_port_messages(char *buf, ssize_t recv_len, uint64_t reception_time) {
  if (recv_len != -1) {
    if ((buf != NULL) && (recv_len > 0)) {
      buf[recv_len - 1] = 0; // we know it's not empty, so make sure there's a null in it.
      debug(2, "New control port message: \"%s\".", buf);
      // we need to get the client shared memory interface name from the front
      char *ip_list = buf;
      char *smi_name = strsep(&ip_list, " ");
      char *command = NULL;
      if (smi_name != NULL) {
        // Every client prefixes its shared memory interface name to every
        // control message it sends. Honouring it -- rather than parsing it off
        // and discarding it -- is what keeps one client's commands from
        // reaching another client's clocks.
        int client_id = get_client_id(smi_name); // creates the record if it doesn't exist
        if (client_id == -1) {
          warn("Could not find or create a record for SMI Interface \"%s\".", smi_name);
          return;
        }
        client_record *client = &clients[client_id];
        clock_source_private_data *clock_private_info = client->clocks_private;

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
            debug(2, "Play.");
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
            debug(2, "Stop");
            if (client->clock_is_active) {
              debug(2, "reset clock_validity_expiration_time to 2.25 seconds in the future.");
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
            debug(2, "Stop Timing for client \"%s\".", get_client_name(client_id));
            client->clock_is_active = 0;
            debug(2, "Clear timing peer group.");
            // Clear only THIS client's clocks. When this cleared a daemon-wide
            // table, a room leaving an AirPlay 2 group took every other room on
            // the host down with it.
            int gc;
            for (gc = 0; gc < MAX_CLOCKS; gc++) {
              memset(&clock_private_info[gc], 0, sizeof(clock_source_private_data));
            }
            // this client's SMI may have obsolete stuff in it
            update_master_clock_info(client_id, 0, NULL, 0, 0, 0, 0);
          } else {
            debug(2, "Start Timing for client \"%s\".", get_client_name(client_id));
            int gc;
            for (gc = 0; gc < MAX_CLOCKS; gc++) {
              memset(&clock_private_info[gc], 0, sizeof(clock_source_private_data));
            }
            if (strcmp(command, "T") == 0) {
              int i;
              for (i = 0; i < MAX_CLOCKS; i++) {
                clock_private_info[i].announcements_without_followups =
                    0; // to allow a possibly silent clock to be revisited when added to a timing
                       // peer list
                clock_private_info[i].follow_up_number = 0;
              }

              // take the first ip and make it the master, permanently

              if (ip_list != NULL) {
                char *new_ip = strsep(&ip_list, " ");
                // look for the IP in the list of clocks, and create an inert entry if not there
                if ((new_ip != NULL) && (new_ip[0] != 0)) {
                  int t = find_clock_source_record(new_ip, clock_private_info);
                  if (t == -1)
                    t = create_clock_source_record(new_ip, clock_private_info);
                  if (t != -1) { // if the clock table is not full, okay
                    debug(2, "Monitor clock at %s.", new_ip);
                  }
                  // otherwise, drop it
                }
              }
              // a new clock timing record will be started now
              debug(2, "reset clock_validity_expiration_time to 5.0 seconds in the future.");
              client->clock_validity_expiration_time =
                  reception_time + 5000000000L; // clock can stop as soon as 6 seconds after a "T"
            } else {
              warn("Unrecognised string on the control port.");
            }
          }
        }
      } else {
        warn("SMI Interface Name not found on the control port.");
      }
    } else {
      warn("Missing or empty packet on the control port.");
    }
  } else {
    warn("Bad packet on the control port.");
  }
}

// The caller must ensure that there is a complete header.
static uint64_t message_clock_id(const char *buf) {
  const struct ptp_common_message_header *header = (const struct ptp_common_message_header *)buf;
  return (((uint64_t)nctohl(&header->clockIdentity[0])) << 32) + nctohl(&header->clockIdentity[4]);
}

void note_direct_message(const char *buf, clock_source_private_data *clock_private_info,
                         uint64_t reception_time) {
  clock_private_info->sender_clock_id = message_clock_id(buf);
  if ((buf[0] & 0xF) == Follow_Up)
    clock_private_info->direct_follow_up_time = reception_time;
}

// A sender can send one clock's messages from several of its addresses (an iPhone uses IPv4,
// link-local and global IPv6), but only one of them is monitored. Some networks lose most of the
// messages from some of the addresses. The Follow_Ups from the others carry the same clock identity
// and give the same time, so use them if the monitored address isn't providing any.
#define DIRECT_FOLLOW_UP_MISSING_AFTER 400000000L // Follow_Ups normally come every 0.125 seconds

int find_clock_needing_follow_up(const char *buf, const clock_source_private_data *clocks_private,
                                 uint64_t reception_time) {
  uint64_t id = message_clock_id(buf);
  if (((buf[0] & 0xF) != Follow_Up) || (id == 0))
    return -1;
  int c;
  for (c = 0; c < MAX_CLOCKS; c++) {
    const clock_source_private_data *record = &clocks_private[c];
    uint64_t known_id = record->clock_id != 0 ? record->clock_id : record->sender_clock_id;
    if (((record->flags & (1 << clock_is_in_use)) != 0) && (known_id == id) &&
        ((record->direct_follow_up_time == 0) ||
         ((int64_t)(reception_time - record->direct_follow_up_time) >
          DIRECT_FOLLOW_UP_MISSING_AFTER)))
      return c;
  }
  return -1;
}

// Follow_Ups can't normally be used until an Announce says which clock is the grandmaster. If
// Announces are being lost, that can take a very long time. So, if no Announce has come within a
// second of the first Follow_Up, and a few Follow_Ups in a row have agreed with the first,
// assume that the sender is its own grandmaster. An Announce, when it comes, replaces the
// assumption -- see handle_announce().
// Return non-zero if the clock can now be used.
#define ASSUME_CLOCK_AFTER 1000000000L      // nanoseconds from the first Follow_Up
#define ASSUME_CLOCK_FOLLOW_UPS 4           // this many in a row must agree...
#define ASSUME_CLOCK_TOLERANCE 200000000L   // ...to within this many nanoseconds

static int assume_clock_from_follow_ups(clock_source_private_data *record, const char *buf,
                                        ssize_t recv_len, uint64_t reception_time) {
  if ((recv_len < 0) || ((size_t)recv_len < sizeof(struct ptp_follow_up_message)))
    return 0;
  const struct ptp_follow_up_message *msg = (const struct ptp_follow_up_message *)buf;
  uint64_t id = message_clock_id(buf);
  uint64_t origin = (((uint64_t)nctohs(&msg->follow_up.preciseOriginTimestamp[0])) << 32) +
                    nctohl(&msg->follow_up.preciseOriginTimestamp[2]);
  origin = origin * 1000000000L + nctohl(&msg->follow_up.preciseOriginTimestamp[6]);
  if ((id == 0) || (origin == 0))
    return 0;
  uint64_t offset = origin - reception_time;
  // Compare with the first of them, not the last, so that a clock that has stopped, or is running
  // slowly, is caught, as well as one that jumps.
  int64_t change = (int64_t)(offset - record->candidate_start_offset);
  if ((record->candidate_follow_ups == 0) || (record->candidate_clock_id != id) ||
      (change > ASSUME_CLOCK_TOLERANCE) || (change < -ASSUME_CLOCK_TOLERANCE)) {
    record->candidate_clock_id = id;
    record->candidate_follow_ups = 1;
    record->candidate_start_time = reception_time;
    record->candidate_start_offset = offset;
  } else {
    record->candidate_follow_ups++;
  }
  if ((record->candidate_follow_ups < ASSUME_CLOCK_FOLLOW_UPS) ||
      ((int64_t)(reception_time - record->candidate_start_time) < ASSUME_CLOCK_AFTER))
    return 0;
  record->clock_id = id;
  record->grandmasterIdentity = id;
  record->grandmasterPriority1 = 248; // the default priorities, in case the clock must be woken
  record->grandmasterPriority2 = 248;
  record->clock_is_assumed = 1;
  // its Follow_Ups are arriving, so it's awake. Don't disturb it when an Announce does come.
  record->wakeup_sent = 1;
  debug(1,
        "No Announce from clock %" PRIx64 " at %s after %.3f seconds and %d Follow_Ups. Assume it "
        "is its own grandmaster.",
        id, record->ip, 1e-9 * (double)(reception_time - record->candidate_start_time),
        record->candidate_follow_ups);
  return 1;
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
    clock_private_info->grandmasterPriority1 =
        msg->announce.grandmasterPriority1; // need this for possibly pinging it later...
    clock_private_info->grandmasterPriority2 =
        msg->announce.grandmasterPriority2; // need this for possibly pinging it later...

    debug(2, "announcement seen from %" PRIx64 " at %s.", clock_private_info->clock_id,
          clock_private_info->ip);

    if (clock_private_info->announcements_without_followups < 5) // don't keep going forever
      // a value of 4 means it's parked --
      // it has seen three, poked the clock and doesn't want to do any more.
      clock_private_info->announcements_without_followups++;

    uint64_t grandmaster_clock_id = nctohl(&msg->announce.grandmasterIdentity[0]);
    uint64_t grandmaster_clock_id_low = nctohl(&msg->announce.grandmasterIdentity[4]);
    grandmaster_clock_id = grandmaster_clock_id << 32;
    grandmaster_clock_id = grandmaster_clock_id + grandmaster_clock_id_low;
    uint32_t clockQuality = ntohl(msg->announce.grandmasterClockQuality);
    uint8_t clockClass = (clockQuality >> 24) & 0xff;
    uint8_t clockAccuracy = (clockQuality >> 16) & 0xff;
    uint16_t offsetScaledLogVariance = clockQuality & 0xffff;
    uint16_t stepsRemoved = ntohs(msg->announce.stepsRemoved);
    uint16_t sourcePortID = ntohs(msg->header.sourcePortID);

    if (clock_private_info->clock_is_assumed != 0) {
      clock_private_info->clock_is_assumed = 0;
      debug(1, "An Announce for clock %" PRIx64 " has arrived. Its grandmaster is %" PRIx64 ", %s.",
            packet_clock_id, grandmaster_clock_id,
            grandmaster_clock_id == clock_private_info->grandmasterIdentity
                ? "as assumed"
                : "not what was assumed");
    }

    clock_private_info->grandmasterIdentity = grandmaster_clock_id;
    clock_private_info->grandmasterPriority1 = msg->announce.grandmasterPriority1;
    clock_private_info->grandmasterQuality = clockQuality;
    clock_private_info->grandmasterClass = clockClass;
    clock_private_info->grandmasterAccuracy = clockAccuracy;
    clock_private_info->grandmasterVariance = offsetScaledLogVariance;
    clock_private_info->grandmasterPriority2 = msg->announce.grandmasterPriority2;
    clock_private_info->stepsRemoved = stepsRemoved;
    clock_private_info->clock_port_number = sourcePortID;

    if (clock_private_info->wakeup_sent == 0) {
      send_awakening_announcement_sequence(
          clock_private_info->clock_id, clock_private_info->ip, clock_private_info->family,
          clock_private_info->grandmasterPriority1, clock_private_info->grandmasterPriority2);
      clock_private_info->wakeup_sent = 1;
    }
  }
}

void handle_sync(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                 __attribute__((unused)) uint64_t reception_time) {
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
    debug(2, "Sync received before announcement -- discarded.");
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
    } else {
      debug(1, "Sync message is too small to be valid.");
    }
  }
}

void handle_follow_up(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                      int client_id, uint64_t reception_time) {
  // The same Follow_Up on the wire is offered to every client that has this
  // clock in its own timing peer group; each keeps its own smoothing state and
  // writes its own shared memory interface.
  client_record *client = &clients[client_id];
  if ((clock_private_info->clock_id == 0) &&
      (assume_clock_from_follow_ups(clock_private_info, buf, recv_len, reception_time) == 0)) {
    debug(2, "Follow_Up received before announcement -- discarded.");
  } else {
    clock_private_info->announcements_without_followups = 0;
    if ((recv_len >= 0) && ((size_t)recv_len >= sizeof(struct ptp_follow_up_message))) {
      // debug_print_buffer(1, buf, recv_len);
      struct ptp_follow_up_message *msg = (struct ptp_follow_up_message *)buf;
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

      debug(2, "FOLLOWUP from %" PRIx64 ", %s.", clock_private_info->clock_id,
            &clock_private_info->ip);
      uint64_t offset = correctedPreciseOriginTimestamp - reception_time;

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
          debug(2, "grandmaster is %" PRIx64 ".", clock_private_info->grandmasterIdentity);
        } else {
          debug(2, "grandmaster has changed from %" PRIx64 " to %" PRIx64 ".",
                clock_private_info->previous_offset_grandmaster,
                clock_private_info->grandmasterIdentity);
          // calculate the difference between offsets using the smoothed previous offset
          int64_t alternative_new_to_old_clock_offset = clock_private_info->previous_offset - offset;
          debug(2, "alternative_new_to_old_clock_offset offset is %" PRId64 " ns, %.6f sec.", alternative_new_to_old_clock_offset, alternative_new_to_old_clock_offset * 1E-9);
          // calculate the difference in the clocks
          int64_t difference_in_reception_times = reception_time - clock_private_info->previous_follow_up_reception_time;
          // debug(1, "difference in reception times: %" PRId64 ", %.3f sec.", difference_in_reception_times, difference_in_reception_times * 1e-9);
          int64_t new_to_old_clock_offset = clock_private_info->previous_preciseOriginTimestamp - (preciseOriginTimestamp - difference_in_reception_times);
          clock_private_info->grandmasterChangeOffset = alternative_new_to_old_clock_offset;
          debug(2, "new_to_old offset is %" PRId64 " ns, %.6f sec.", clock_private_info->grandmasterChangeOffset, clock_private_info->grandmasterChangeOffset * 1E-9);
          debug(2, "alternative-to-standard difference is %" PRId64 " ns, %.6f sec.", alternative_new_to_old_clock_offset - new_to_old_clock_offset, (alternative_new_to_old_clock_offset - new_to_old_clock_offset) * 1E-9);
          
          // pretend
          clock_private_info->previous_offset_time = clock_private_info->previous_follow_up_reception_time;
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
            debug(2, "Clock %" PRIx64 " record (re)starting at %s.", clock_private_info->clock_id,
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
        debug(2,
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

        clock_private_info->previous_offset = smoothed_offset;
        clock_private_info->previous_offset_time = reception_time;

      } else {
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
            debug(2,
                  "Clock ID: %" PRIx64 ", %" PRIx64 ", %s, Origin: %016" PRIx64 ", LPT: %016" PRIx64
                  ", Offset: %016" PRIx64 ", Universal Offset: %016" PRIx64 ", packet length: %zd.",
                  clock_private_info->clock_id, last_tlv_clock, hex_string(lastGmPhaseChange, 12),
                  preciseOriginTimestamp, lpt, offset, huh, recv_len);

            debug(2,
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
  clock_private_info->previous_follow_up_reception_time = reception_time;
}
