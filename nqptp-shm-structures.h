/*
 * This file is part of the nqptp distribution (https://github.com/mikebrady/nqptp).
 * Copyright (c) 2021--2026 Mike Brady.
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

#ifndef NQPTP_SHM_STRUCTURES_H
#define NQPTP_SHM_STRUCTURES_H

#define NQPTP_INTERFACE_NAME "/nqptp"

// This number identifies the whole interface to NQPTP: the control connection described below
// and the layout of the shared memory structures. It changes when either changes incompatibly.
// Version 12 introduced the control connection and removed the UDP control port (9000).
#define NQPTP_SHM_STRUCTURES_VERSION 12

// The control connection.
// A client controls NQPTP by opening a connection to the Unix-domain socket (type SOCK_STREAM)
// with the pathname below. The connection has a lifetime, so each side finds out when the other
// side has gone away, however that happens.
//
// The conversation is in lines of text, each ending in a newline and no more than 4096 bytes long
// including the newline.
// The client starts with
//   HELLO <protocol version> <shared memory interface name>
// where the protocol version is NQPTP_CONTROL_PROTOCOL_VERSION.
// NQPTP creates the named shared memory interface, so it exists when the reply arrives, and replies
//   OK <protocol version> smi<shared memory interface version>
// or, if the name can not be used or the connection can not be accepted,
//   ERR <reason>
// and closes the connection. A name that is already owned by a live connection is refused.
// A connection can instead start with
//   WATCH <protocol version> <shared memory interface name>
// which names a client that already exists and is owned by another connection. NQPTP replies
//   OK <protocol version> smi<shared memory interface version>
// or "ERR none" if there is no such client, and closes the connection in that case. A watcher is
// only allowed the "S" command, described below, for that client, so it can look without changing
// anything about the client, though a plain "S" restarts the client's window. If the client goes
// away, NQPTP replies "ERR gone" to the next command and closes the connection.
// Following an OK, the client sends the commands described below, one to a line, without the
// name. NQPTP replies only to the "S" command.
// The client owns the named interface for as long as the connection lasts. When the connection
// is closed by either side, NQPTP removes the interface and forgets everything about the client.
// A connection that does not complete the HELLO within a few seconds is closed.
#define NQPTP_CONTROL_SOCKET_DIRECTORY "/var/run/nqptp"
#define NQPTP_CONTROL_SOCKET_PATH NQPTP_CONTROL_SOCKET_DIRECTORY "/control"
#define NQPTP_CONTROL_PROTOCOL_VERSION 1
#define NQPTP_CONTROL_LINE_MAX 4096

// The control connection expects a command with the first character being a command letter
// and the rest being any arguments, the whole not to exceed 4096 characters.
// The "T" command must be followed by nothing or by
// a space and a space-delimited list of IPv4 or IPv6 numbers, which may be preceded by the
// identity of the clock, as 16 hexadecimal digits, or by "-" if it is not known:
//   T [<clock id> | -] <ip> [<ip> ...]
// The IPs, if provided, become the new list of timing peers, replacing the previous list.
// The first IP number is the clock that NQPTP will listen to. It should be the address that the
// source device is actually sending from, as far as the client can tell.
// The remaining IP addresses are the other addresses of the same device, and possibly of the
// other devices. They are not used for timing in this version of NQPTP, but NQPTP notes whether a
// Follow_Up arrives from them.
// The IPs may include those of other devices. A PTP message from one of the other addresses is
// accepted if the clock identity in its header is the given clock id or is that of the grandmaster
// named in the Announce messages from the first address, and is otherwise ignored.
// Messages from the first address are always accepted.
// Information held about an address that is in both the old list and the new list is kept.
// Information held about an address that is not in the new list is deleted.
// If no timing list is provided, everything is deleted.
// The "B" command is a message that the client -- which generates the clock --
// is about to start playing.
// NQPTP uses it to determine that the clock is active and will not sleep.
// The "E" command signifies that the client has stopped playing and that
// the clock may shortly sleep.
// The "P" command signifies that SPS has paused play (buffered audio only).
// The clock seems to stay running in this state.
//
// The "S" command asks for the status of the timing peers. "S keep" asks for it without starting
// a new window (see below), so that a client can look without disturbing another reader. NQPTP replies with lines of text, ending
// with a line "END":
//   START report_format=<n> peer_group_gen=<n> sample_time=<seconds>
//   A <ip> main=<0|1> clock=<id> gm=<id> steps=<n|-> record_age=<seconds>
//   P <ip> <PTP port|-> principal=<0|1> annc=<n> sync=<n> flup=<n> sgnl=<n> mgmt=<n> other=<n>
//     sync_lost=<n> flup_lost=<n> last=<seconds|->
//   W window=<seconds> samples=<n> jitter_mean=<uS> jitter_max=<uS> diff_mean=<uS> diff_max=<uS>
// (each "P" line is a single line). There is an "A" line for each address in the timing peer list,
// the main address first, and under it a "P" line for each PTP port it has sent from, lowest port
// first. An address that has sent nothing has one "P" line, with "-" in place of the PTP port.
// The "W" line follows the main address's "P" lines.
// "report_format" is the version of this format of reply, currently 1.
// "peer_group_gen" goes up by one with every "T", so a change of timing peer group can be seen.
// "sample_time" is the time, in seconds, since NQPTP started, at which the status was taken, so that a reader can
// work out the time between two replies.
// "window" is the time the "W" figures cover: the time since the previous "S" that did not say "keep" or, if
// there has not been one, since the main address began to be monitored.
// "record_age" is the time since the address was first monitored. If it goes down, the address has been
// started afresh, and its counts have started again from zero.
// The "P" counts are of the messages of each type received, and of the Syncs and Follow_Ups found
// missing from the sequence numbers. They are cumulative, so take differences between replies
// to get rates. "last" is the time since the latest message from the PTP port.
// The "W" figures are for the window only -- they start again after each "S" without "keep", but the timing
// smoothing is not affected. "jitter" is the size of the change in the time offset from one Sync
// to the next; "diff" is the offset measured from a Sync minus its smoothed value. The smoothing follows increases in the
// offset quickly and decreases slowly, so the mean is normally negative, and the maximum shows the largest rise.
// An address can use up to ten PTP ports. Beyond that, the silent port with the longest silence is replaced.

// When the clock is active, it is assumed that any decreases in the offset
// between the local and remote clocks are due to delays in the network.
// NQPTP smooths the offset by clamping any decreases to a small value.
// In this way, it can follow clock drift but ignore network delays.

// When the clock is inactive, it can stop running. This causes the offset to decrease.
// NQPTP clock smoothing would treat this as a network delay, causing true sync to be lost.
// To avoid this, when the clock goes from inactive to active,
// NQPTP resets clock smoothing to the new offset.

#include <inttypes.h>
#include <pthread.h>

typedef struct {
  uint64_t master_clock_id;                 // the current master clock
  uint64_t local_time;                      // the time when the offset was calculated
  uint64_t local_to_master_time_offset;     // add this to the local time to get master clock time
  uint64_t clock_change_offset;             // when the clock changes while the clock is in use
                                            // this is the difference between the old and new offsets
  uint64_t master_clock_start_time;         // this is when the master clock became master
} shm_structure_set;

// The actual interface comprises a shared memory region of type struct shm_structure.
// This comprises two records of type shm_structure_set. 
// The secondary record is written strictly after all writes to the main record are
// complete. This is ensured using the __sync_synchronize() construct.
// The reader should ensure that both copies match for a read to be valid.
// For safety, the secondary record should be read strictly after the first.

struct shm_structure {
  uint16_t version; // check this is equal to NQPTP_SHM_STRUCTURES_VERSION
  shm_structure_set main;
  shm_structure_set secondary;
};

#endif
