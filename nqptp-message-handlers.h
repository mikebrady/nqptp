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
int packet_clock_id_is_acceptable(int client_id, clock_source_private_data *clocks_private,
                                  int the_clock, uint64_t packet_clock_id, const char *address);

// Count a received message, for the statistics. Announce, Sync, Follow_Up, Signaling and Management
// messages are counted separately, and messages of any other type are counted together. The clock
// identity in the message, and the grandmaster identity and steps removed if it is an Announce, are
// remembered, whether or not the message is ignored.
// "accepted" is zero if the message is being ignored because of its clock identity, in which case it
// is not counted.
void count_message(clock_source_private_data *clock_private_info, int message_type, int accepted,
                   uint64_t packet_clock_id, const char *buf, ssize_t recv_len);

// note, and log once, the first Follow_Up from any address of the client's timing peer group
void note_follow_up(int client_id, clock_source_private_data *clock_private_info);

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

// Log the TLVs of a Signaling message, at debug level 3, when the first is seen and when they change.
void handle_signaling(char *buf, ssize_t recv_len, clock_source_private_data *clock_private_info);

// process a "T", "B", "E" or "P" command (with any arguments) for a client
void process_client_command(int client_id, char *args, uint64_t reception_time);

#endif