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

#ifndef NQPTP_MESSAGE_HANDLERS_H
#define NQPTP_MESSAGE_HANDLERS_H

#include "general-utilities.h"
#include "nqptp-clock-sources.h"
#include <sys/types.h>

// Is a PTP message from this record's address acceptable, given the clock identity in its header?
// If the client said what the clock's identity should be, messages are accepted from the main
// address regardless, and from the others if they carry that identity or that of the main clock's
// grandmaster. A message that does not match is logged, once.
// Find the main address's record, or NULL if there isn't one.
clock_source_private_data *find_main_record(clock_source_private_data *clocks_private);

// Is this an address that is timed? The main address is, and so is any other address that carries
// the identity of the main clock or of its grandmaster. Timing an address means processing its
// Announce, Sync and Follow_Up messages as for the main address, but for the time being, only the
// main address provides timing information.
int is_timed_address(clock_source_private_data *clocks_private,
                     const clock_source_private_data *record, uint64_t packet_clock_id);

int clock_id_is_relevant(clock_source_private_data *clocks_private,
                         const clock_source_private_data *record, uint64_t id);
// Make the text of the reply to an "S" command for a client. Unless "keep" is not zero, this also
// starts a new measuring window. The reply is a malloc'd string, which the caller frees, or NULL if
// there is no memory.
char *make_status_reply(int client_id, uint64_t now, int keep);

// When NQPTP started, on the clock that get_time_now() uses.
extern uint64_t nqptp_start_time;

int packet_clock_id_is_acceptable(int client_id, clock_source_private_data *clocks_private,
                                  int the_clock, uint64_t packet_clock_id, const char *address);

// Count a received message, for the status reply ("S" command). Announce, Sync, Follow_Up, Signaling and Management
// messages are counted separately, and messages of any other type are counted together. The clock
// identity in the message, and the grandmaster identity and steps removed if it is an Announce, are
// remembered, whether or not the message is ignored.
// "accepted" is zero if the message is being ignored because of its clock identity, in which case it
// is not counted.
void count_message(clock_source_private_data *clock_private_info, int message_type, int accepted,
                   uint64_t packet_clock_id, const char *buf, ssize_t recv_len);

// Find the record of a PTP port's stream of messages from an address, making one if there is room.
// Returns NULL if there is no room.
ptp_stream *stream_for_port(clock_source_private_data *record, uint16_t port);

// Whether messages from a PTP port are the ones that provide the timing for an address. The first PTP
// port seen is, until Announce messages show that another has better clock information.
int is_principal_port(clock_source_private_data *record, uint16_t port);
int sync_time_for_follow_up(clock_source_private_data *clock_private_info, char *buf, ssize_t recv_len,
                            uint64_t *sync_time);

// note a Sync, and log once the first Sync from any address of the client's timing peer group
void note_sync(int client_id, clock_source_private_data *clock_private_info);

void handle_announce(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                     uint64_t reception_time);

void handle_sync(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                 uint64_t reception_time);

void handle_follow_up(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info,
                      int client_id, uint64_t reception_time);


// Has a grandmaster clock slowed or stopped? The offset is checked over windows of four seconds. This
// returns 1 and the rate (the clock's seconds per second of ours) if the clock advanced by less than 80%
// of the elapsed time in the latest window, and 0 otherwise.
int clock_has_slowed(clock_source_private_data *record, uint64_t reception_time, uint64_t offset,
                     double *rate);


// process a "T", "B", "E" or "P" command (with any arguments) for a client
void process_client_command(int client_id, char *args, uint64_t reception_time);

#endif