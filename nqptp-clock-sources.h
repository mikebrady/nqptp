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

#ifndef NQPTP_CLOCK_SOURCES_H
#define NQPTP_CLOCK_SOURCES_H

#include "nqptp-shm-structures.h"
#include "nqptp.h"

typedef enum { clock_is_in_use, clock_is_master } clock_flags;

// information about each clock source
// A clock that sends this many Announces without any Follow_Up is woken, once. Announces are
// expected every 0.25 seconds, so five Announces take about one second to arrive.
#define ANNOUNCEMENTS_BEFORE_WAKEUP 5

// What is known about the messages from one PTP port of an address. An address can send messages
// from more than one PTP port, each with its own sequence numbers and its own Announce messages.
// One of the streams, the principal, is the one that provides the timing.
#define MAX_PTP_STREAMS 4
typedef struct {
  int in_use;
  uint16_t port; // the PTP port number, from the header of each message
  // the clock information in the latest Announce, for choosing the principal stream
  int announce_seen;
  uint8_t priority1;
  uint32_t quality; // class, accuracy and variance together -- lower is better
  uint8_t priority2;
  uint64_t grandmaster_id;
  uint16_t steps_removed;
  // sequence numbers, checked only at debug level 3
  int sync_seen;
  uint16_t last_sync_sequence_id;
  unsigned int syncs_missing;
  int follow_up_seen;
  uint16_t last_follow_up_sequence_id;
  unsigned int follow_ups_missing;
  // for --statistics: what is shown for the stream, and the counts since the last report
  uint64_t packet_clock_id; // the clock identity in the latest message
  uint64_t statistics_grandmaster_id;
  int statistics_steps_valid;
  uint16_t statistics_steps;
  uint32_t announces_received;
  uint32_t syncs_received;
  uint32_t follow_ups_received;
  uint32_t signalings_received;
  uint32_t managements_received;
  uint32_t others_received; // messages of any type other than Announce, Sync, Follow_Up, Signaling and Management
} ptp_stream;

typedef struct {
  char ip[64]; // 64 is nicely aligned and bigger than INET6_ADDRSTRLEN (46)
  int family;  // AF_INET or AF_INET6
  int follow_up_number;
  int announcements_without_followups; // add 1 for every announce, reset with a followup
  uint64_t clock_id;
  uint64_t previous_offset, previous_offset_time, previous_offset_grandmaster,
      previous_preciseOriginTimestamp, previous_sync_reception_time;
  uint64_t mastership_start_time; // set to the time of the first sample used as master

  // for garbage collection
  uint64_t time_of_last_use; // will be taken out of use if not used for a while and not in the
                             // timing peer group
  uint8_t flags;             // stuff related specifically to the clock itself

  // these are for finding the best clock to use
  // See Figure 27 and 27 pp 89 -- 90 for the Data set comparison algorithm
  uint16_t clock_port_number; // used along with the clock_id as the portIdentity
  uint8_t grandmasterPriority1;
  uint32_t grandmasterQuality; // class/accuracy/variance -- lower is better
  uint8_t grandmasterClass;
  uint8_t grandmasterAccuracy;
  uint16_t grandmasterVariance;
  uint8_t grandmasterPriority2;
  uint64_t grandmasterIdentity;
  uint16_t stepsRemoved;
  int64_t grandmasterChangeOffset;
  int identical_previous_preciseOriginTimestamp_count;
  int has_expected_clock_id;   // non-zero if the client said what the clock's identity should be
  uint64_t expected_clock_id;  // ... which is this
  int mismatch_reported;       // set when a message with a different clock identity has been logged
  int is_main_address; // 1 for the first address in the timing peer list, the one used for timing;
                       // 0 for the others, which are only watched for Follow_Up messages

  // reference sample for detecting a grandmaster clock that has slowed or stopped
  int slow_ref_valid;
  uint64_t slow_ref_grandmaster, slow_ref_time;
  int64_t slow_ref_offset;
  int slow_reported;       // the main address's clock has been logged as slowed or stopped
  int syncs_disappeared;   // the main address's Syncs have been logged as disappeared
  uint64_t last_sync_arrival_time; // when the latest Sync from the principal PTP port arrived, for the log
  int offset_change_pending; // the Syncs are back: log the change in the offset at the next Follow_Up
  int64_t jitter_estimate;       // a running estimate of the size of the jitter in the offset, in nanoseconds
  uint64_t last_packet_clock_id; // the clock identity in the latest message from this address
  uint64_t last_grandmaster_id;  // the grandmaster identity in the latest Announce from this address
  // To find out whether the Follow_Up Information TLV says by how much the time changes when the
  // grandmaster does, the TLV is logged when it changes, along with the change in the offset that
  // was actually measured when the grandmaster last changed.
  int tlv_seen;
  // the latest Signaling message body that was logged, so that only a change is logged again
  int signaling_seen;
  int last_signaling_length;
  uint8_t last_signaling[64];
  int tlv_log_pending; // the number of TLVs still to be logged, after the grandmaster changes
  uint16_t last_gm_time_base_indicator;
  uint8_t last_gm_phase_change[12];
  int last_grandmaster_jump_valid;
  int64_t last_grandmaster_jump; // the offset after, minus the offset before, the grandmaster changed
  int64_t last_grandmaster_jump_interval; // the time between the samples it was calculated from, in nanoseconds
  uint64_t monitoring_start_time; // when monitoring of this address began
  ptp_stream streams[MAX_PTP_STREAMS]; // one for each PTP port that has sent a message
  // the arrival of the latest Sync from the principal PTP port, for timing its Follow_Up
  int sync_time_valid;
  uint16_t sync_time_port;
  uint16_t sync_time_sequence_id;
  uint64_t sync_time;
  int principal_valid;                 // set when a principal stream has been chosen
  uint16_t principal_port;             // the PTP port of the stream that provides the timing
  int first_follow_up_logged; // set when the first Follow_Up from this address has been logged

} clock_source_private_data;

// information on each client
typedef struct {
  int shm_fd;
  struct shm_structure *shared_memory; // the client's individual smi interface
  char shm_interface_name[64];         // it's name

  // Everything below is per-client state that used to be file-scope globals in
  // nqptp-message-handlers.c, shared by every client on the host.
  //
  // That sharing is the bug this restores multi-client support to fix. A bare
  // "T" (stop timing) from ANY client ran "delete all the clocks" over the one
  // global table and zeroed the one global master clock, so a room leaving an
  // AirPlay 2 group silently stopped playback in every other room on the same
  // machine -- the departing instance deleted the clock its neighbours were
  // still using. Each client now has its own clock table, its own activity
  // state and its own shared memory interface, so its control messages can
  // only ever affect itself.
  clock_source_private_data clocks_private[MAX_CLOCKS];
  int clock_is_active;
  uint64_t clock_validity_expiration_time;
  int reset_clock_smoothing;
  int first_follow_up_seen; // set when a Follow_Up arrives from any address in the timing peer list
  // The serial number of the control connection that owns this client, or 0 if there is none.
  // A client is created by a control connection and removed when the connection ends.
  uint32_t owner_connection;
} client_record;

extern client_record clients[MAX_CLIENTS];

int find_clock_source_record(char *sender_string, clock_source_private_data *clocks_private_info);

int create_clock_source_record(char *sender_string, clock_source_private_data *clocks_private_info);

void update_clock_self_identifications(clock_source_private_data *clocks_private_info);

void manage_clock_sources(uint64_t reception_time, clock_source_private_data *clocks_private_info);

int get_client_id(char *client_shared_memory_interface_name);
// the id of the client with this name, or -1. Does not create anything.
int find_client_by_name(const char *client_shared_memory_interface_name);
// put the client back to its initial state: no clocks, inactive, shared memory cleared
void reset_client_state(int client_id);
// is this a name that can safely be used for a shared memory interface?
int shm_interface_name_is_acceptable(const char *name);
const char *get_client_name(int client_id);
// non-zero if this client slot currently holds a live named interface
int client_is_in_use(int client_id);
int delete_client(int client_id);
int delete_clients();

void update_master_clock_info(int client_id, uint64_t master_clock_id, const char *ip,
                              uint64_t local_time,
                              uint64_t local_to_master_offset,
                              uint64_t clock_change_offset,
                              uint64_t mastership_start_time);

#endif
