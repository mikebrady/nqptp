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

#ifndef NQPTP_CONTROL_SOCKET_H
#define NQPTP_CONTROL_SOCKET_H

#include <stdint.h>
#include <sys/select.h>

// The control socket is how clients control NQPTP. See nqptp-shm-structures.h for the protocol.

// Create the listening socket. Returns 0 if it is open, -1 (after saying why) if not.
int control_socket_open(void);

// Add the listening socket and the connections to the set. Returns the highest descriptor added,
// or -1 if none were.
int control_socket_add_to_set(fd_set *set);

// Handle whatever is ready in the set, and end any connection that has overstayed its welcome.
void control_socket_service(fd_set *readable, uint64_t now);

// Close everything, remove the clients the connections own, and remove the socket.
void control_socket_close(void);

#endif
