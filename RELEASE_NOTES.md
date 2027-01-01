## Version: 1.2.9-dev-??, smi12
**Control by Unix-domain socket (incompatible change)**
* NQPTP is now controlled through a connection to a Unix-domain stream socket at `/var/run/nqptp/control`. A client opens a connection and names the shared memory interface it wants. NQPTP creates the interface and removes it when the connection closes, however that happens -- including if the client crashes or is killed. The client is told if NQPTP goes away. The protocol is described in `nqptp-shm-structures.h`.
* The UDP control port, port 9000, has been removed. This closes a window in which the port could be taken by another process, and means that local processes can no longer send NQPTP control messages as datagrams. The socket is, for now, open to all local users.
* The Shared Memory Interface (SMI) version is now 12, i.e. `smi12`. The version number now covers the control interface as well as the layout of the shared memory structures, which is unchanged:
```
$ nqptp -V
Version: 1.2.9-dev-??. Shared Memory Interface Version: smi12.
```
* A `T` message may now list all of the sender's addresses, with the address the timing is expected to come from first. The list may be preceded by the identity of the sender's clock, as 16 hexadecimal digits, or by `-` if it is not known. Messages from the other listed addresses are ignored unless they carry that identity or that of the grandmaster named in the sender's Announce messages. Messages from the first address are always accepted. Information held about an address that is in both the old and the new list is kept, and information about an address that is no longer listed is deleted. A bare `T` deletes everything, as before. Only the first address is used for timing. The others are watched, but only to note whether a Follow_Up arrives from them.
* The maximum length of a control line is now 4096 bytes.
* NQPTP no longer sends its wake-up Announce messages to a clock as soon as it hears the clock's first Announce. A clock is now woken, once, only if five Announces (about a second's worth) arrive from its first address and no Follow_Up has arrived from any of the sender's addresses. This is logged at debug level 1, as is the first Follow_Up from each address, which is said to be either from the main address or from another address, together with the time since monitoring of that address began.
* Messages from an address in the timing peer list are now acted on only if they carry the identity of the main clock or of its grandmaster, as given in the `T` message or as learned from the main address's own messages. Messages from other addresses are discarded. Timing is still taken from the main address only.
* Messages from an address that carries the identity of the main clock, or of its grandmaster, are now timed in the same way as those from the main address, but the result is not used: only the main address provides timing information to Shairport Sync. The `--statistics` table shows how each such address's time offset compares with the main address's, and its jitter.
* At debug level 3, NQPTP now logs the contents of the Follow_Up Information TLV when it is first seen, when its time base indicator changes, and for the first few Follow_Ups after the grandmaster changes, together with the change in the time offset that was measured when the grandmaster changed. Both this and the grandmaster change itself are logged as table rows, each table with its header logged once. When the grandmaster changes, a few short lines compare the difference in the clocks that NQPTP measured with the phase change that the sender gave, and say how far the clocks could have drifted between the two samples. This is to see whether a sender uses the TLV's `lastGmPhaseChange` to say by how much the time changes when the grandmaster does.
* A new `--statistics` option makes NQPTP log, every ten seconds, a table of how many Announce, Sync, Follow_Up, Signaling and Management messages, and messages of all other types together, have arrived from each address in each client's timing peer group, with each address's grandmaster and steps removed. If no message at all arrives in an interval, the table is not logged: a line `...` is logged instead (unless no table has yet been logged), and logging resumes, with a new interval starting at the first message, when a message arrives. The table's headings are abbreviated. At `-vv` and above it also shows, after a vertical bar, each address's smoothed offset relative to the main address's, and an estimate of its jitter, both in microseconds. A line `--` separates a table that has more than one row from the tables before and after it.
* NQPTP now logs, at debug level 1, when the main address's grandmaster clock has slowed or stopped (it advanced by less than 80% of the elapsed time over four seconds), when the main address's Syncs have disappeared (none for two seconds), and when they are back. At debug level 3 it also logs how much the clock offset changed while they were missing. Nothing is done about it. Smoothing carries on.
* NQPTP now logs `An 'E' command was received.` at debug level 1.
* An address can send messages from more than one PTP port, each with its own sequence numbers and Announce messages. NQPTP now keeps the clock information for each PTP port, and takes the timing from the principal PTP port of an address: the one with the best clock information, or the first one seen until Announce messages show better. A change of principal is logged. The `--statistics` table has a row for each PTP port, with a new PTP Port column, and the asterisk marks the principal PTP port of the main address. At debug level 3, NQPTP logs messages missing from the sequence numbers of each PTP port.
* The timing is now taken from the arrival time of each Sync message, paired with its Follow_Up by PTP port and sequence number, and not from the arrival time of the Follow_Up, which is sent later by a variable amount. A Follow_Up whose Sync did not arrive is not used for timing.
* Nothing is gathered for the statistics, or for the log, unless `--statistics` or the debug level asks for it.
* At debug level 3, NQPTP now logs each new combination of clock identity and PTP port number it sees in messages from an address, to show whether more than one stream of messages arrives from it.
* NQPTP now logs, at debug level 1, when the grandmaster of the main address has changed, giving the old and the new grandmaster.
* NQPTP now logs, at debug level 1, when the main address sends an IEEE 802.1AS Message Interval Request in a Signaling message, giving the Sync interval it asks for. This has been seen about a second and a half before a grandmaster change.
* At debug level 3, NQPTP now logs the TLVs of Signaling messages, in a table, when the first is seen from an address and whenever its contents change. Signaling messages are otherwise ignored.
* NQPTP and Shairport Sync must be updated together. A Shairport Sync at `smi11` can not control this NQPTP, and this NQPTP can not be controlled by it. Shairport Sync will say that NQPTP may be missing or obsolete and will fall back to classic AirPlay operation.
* Shared memory interfaces are now created with mode `0644`, so only NQPTP can write to them, and a failure to create one no longer stops NQPTP.
* NQPTP now stops with an error message if it can not open the control socket. On systems with systemd, `nqptp.service` creates the directory `/var/run/nqptp`. Elsewhere, NQPTP creates it.
* The control socket is not yet available on OpenBSD, where NQPTP's `pledge()` promises do not allow it. NQPTP will not start there for now.

## Version: 1.2.9-dev-19-g7ddc72e, smi11
Make NQPTP a little more robust by improving parameter checking.

## Version: 1.2.9-dev-14-g0c6e601, smi11
**BugFix**
* On macOS (Darwin), stop setting the priority of the main thread in Linux fashion. It actually demotes the thread's priority to a very low level on macOS (Darwin). ATM, we don't set the thread priority on macOS.

## Version: 1.2.9-dev-12-gdbfd3ba, smi11

**Support macOS (Darwin)**
* Define `CONFIG_FOR_DARWIN`, and don't require `librt`.
* Use the BSD code paths on Darwin: `AF_LINK` for the device MAC address and plain `MAP_SHARED` `mmap` for the shared memory.
* `shm_ftruncate()`: macOS allows a POSIX shared memory object to be sized only once, so `ftruncate()` on a segment left over from a previous run fails with `EINVAL`. Skip the resize if the segment is already big enough.
* `check-gitversion`: use `printf` rather than the non-portable `echo -n`, which macOS's `/bin/sh` writes out literally, breaking `gitversion.h`.
* Use `CLOCK_UPTIME_RAW` as the basis for timing. This is effectively the same clock as is used by Shairport Sync on macOS.
* Use the arrival time of a `UDP` packet provided by the kernel instead of the less precise time at which the thread resumes after receiving the packet. This should improve timing accuracy and stability.
     
Ports 319 and 320 can be bound without `root` on macOS, so NQPTP can run as an ordinary user.

Note that Macs running on Apple Silicon have AirPlay playback built in and don't need Shairport Sync or NQPTP. And a Mac can not be both an AirPlay source (e.g. from Apple Music) and an AirPlay receiver (e.g. Shairport Sync) at the same time.

Sincere thanks to [Filipe](https://github.com/filipef101) for the [PR](https://github.com/mikebrady/nqptp/pull/51).

## Version: 1.2.9-dev-??-g1c4c127, smi11
**Support Multiple Instances of Shairport Sync**
* Restore per-client handling so separate instances of Shairport Sync can operate independently. Thanks to [Jay Love](https://github.com/jslove) for the [PR](https://github.com/mikebrady/nqptp/pull/50).

## Version: 1.2.9-dev-7-g49c419c, smi11

Make grandmaster clock handoff smoother. Clock handoff can occur when you add another player, such as a HomePod or Apple TV, to the output devices. The clocks in such devices may "take over" clocking at that point.

* When a clock grandmaster changes (and its offset from local time changes), the difference between the old and new offsets is passed to Shairport Sync.
* The PTP `correction_field` is used in calculating precise timing.
* Smoothing continues even when grandmother clocks change.
* Code has been added to explore standard added TLVs (Tag-Length-Value items) in PTP `FollowUp` messages.

* The Shared Memory Interface (SMI) of the updated NQPTP is now 11, i.e. `smi11`:
```
$ nqptp -V
Version: 1.2.9-dev-7-g49c419c. Shared Memory Interface Version: smi11.
```
Please note that the SMI version in NQPTP and Shairport Sync must match -- you may need to update Shairport Sync. At this time, the `development` branch of Shairport Sync is at `smi11`.

## Version 1.2.8
* A new `man` file. Thanks again to [Chris Boot](https://github.com/bootc) for the [PR](https://github.com/mikebrady/nqptp/pull/48).

## Version 1.2.7
* With this update, `pkg-config` is used to determine the correct location for `systemdsystemunitdir`.
* Additionally, `--with-systemdsystemunitdir`  `./configure...` option is added to allow the location to be over-ridden.

**Note** If you are updating an existing installation, you'll need to delete the existing service file as directed in the [README](https://github.com/mikebrady/nqptp/blob/main/README.md#remove-old-service-files). 

Thanks to [Chris Boot](https://github.com/bootc) for the [PR](https://github.com/mikebrady/nqptp/pull/46).

## Version 1.2.6 
* This update should make synchronisation a little better and a little smoother.

  **Note** If you are updating an existing installation, you'll need to delete the existing service file as directed in the [README](https://github.com/mikebrady/nqptp/blob/main/README.md#remove-old-service-files). You must also redo the `./configure --with-systemd-startup` step to generate the updated `systemd` service file.

## Version: 1.2.5-dev-29-ga93ba70
* Use a new method to get versioning information from `git describe`. It recognises when a repository gets 'dirty' immediately.

## Version: 1.2.5-dev-27-gb59628b
* Use Linux scheduling to give NQPTP slightly increased priority. This should make it more likely that NQPTP will be able to accurately time the arrival of timing packets and thus make synchronisation a little smoother. At startup, NQPTP will request FIFO scheduling and an associated priority. If it's not available, it will just carry on as before. The `systemd` service file has been updated to grant NQPTP limited permission to set scheduling and priority.
  
## Version: 1.2.5-dev-24-g494ff3f
* Following a [suggestion](https://github.com/mikebrady/nqptp/issues/33) by [Jörn Nettingsmeier](https://github.com/nettings), use the `DynamicUser` facility provided by `systemd` to define the system user needed to run the NQPTP daemon. Many thanks to them. New installations will use this arrangement.
  Optionally, if you wish to use it on an existing installation:
  ```
  # rm /usr/local/lib/systemd/system/nqptp.service
  # systemctl daemon-reload
  ```
  before building and installing NQPTP.  

## Version: 1.2.5-dev-18-gb8384c4
* Documentation fix. Thanks to [Rudi Heitbaum](https://github.com/heitbaum) for a documentation fix in [PR 34](https://github.com/mikebrady/nqptp/pull/34).
## Version: 1.2.5-dev-16-g32bfe78
* OpenBSD compatibility, thanks to the work of [Klemens Nanni](https://github.com/klemensn) in [PR 31](https://github.com/mikebrady/nqptp/pull/31). This work includes: using OpenBSD's `pledge(2)` facilities to harden the security of NQPTP, dropping priviliges as soon as possible, and running as the same user as the Shairport Sync application. (Note that at present on Linux, NQPTP runs as the user `nqptp` while Shairport Sync runs as the user `shairport-sync`. For consistency, this may change in future.)  
## Version: 1.2.5-dev-5-g475d7a1
* Fixup for FreeBSD compilation error -- change the order of some of the `#include` files.
## Version: 1.2.5-dev-2-gb5321a8
* Stop using `setcap` on the `nqptp` binary at install time and instead use systemd's AmbientCapabilities to give the `nqptp` daemon the capability to access ports 319 and 320. Many thanks to [Hs_Yeah](https://github.com/Hs-Yeah) for the [PR](https://github.com/mikebrady/nqptp/pull/26).
* Improve some error messages.
* Update a few documentation errors.
* Fix some compilation errors on FreeBSD. Thanks to [Emanuel Haupt](https://github.com/ehaupt) who also discovered these errors and proposed a fix.

When updating NQPTP on Linux, be sure to remove old service files as directed in the [README](https://github.com/mikebrady/nqptp/blob/main/README.md#remove-old-service-files).
Note: Shairport Sync must be using Shared Memory Interface Version: `smi10`. Check by running:
```
$ shairport-sync -V
```

## Version: 1.2.4
This is an important security update. The Shared Memory Interface of the updated NQPTP is now 10, i.e. `smi10`:
```
$ nqptp -V
Version: 1.2.4. Shared Memory Interface Version: smi10.
```
1. When updating NQPTP on Linux, be sure to remove old service files as directed in the [README](https://github.com/mikebrady/nqptp/blob/main/README.md#remove-old-service-files).
2. You must update Shairport Sync to ensure that it's Shared Memory Interface version is also 10 in order to be compatible with this NQPTP update.
3. Having completed both updates and installations, remember to restart NQPTP first and then restart Shairport Sync.

**Security Updates**
* A crashing bug in NQPTP has been fixed.
* The communications protocol used between NQPTP and Shairport Sync has been revised and made more resilient to attempted misuse.
* In Linux systems, NQPTP no longer runs as `root` -- instead it is installed at the `# make install` stage to run as the restriced user `nqptp`, with access to ports 319 and 320 set by the installer via the `setcap` utility.

## Version: 1.2
* The protocol that Shairport Sync and NQPTP use to communicate with one another has been updated to reflect changes in NQPTP's operation. Please update both NQPTP and Shairport Sync so that they both use the same Shared Memory Interface Version. 

**Enhancements**
* Enable NQPTP to respond to information about the state of the player -- whether is is playing, stopped or paused. The "B" command is a message that the client -- which generates the clock -- is about to start playing. The "E" command signifies that the client has stopped playing and that the clock may shortly sleep. The "P" command signifies that play has paused (buffered audio only). The clock seems to stay running in this state.
This is important because the clock from the source can stop or run slow when the source is not actively playing. This arrangement seems to be much more resilient than having NQPTP try to detect when a clock is stopped or running slow. It also allows the code to be  simplified.

## Version: 1.1-dev-207-ge14575b
**Bug Fix**
* Due to a bug, the ports used by NQPTP -- ports 319, 320 and 9000 -- had to be available on all IP protocols on the system. For example, if IPv6 and IPv4 were available on the system and a port could be opened on IPv4 but not on IPv6 , Shairport Sync would fail. This has been fixed. As before, ports will be opened on all IP protocols available, but only one needs to be successfully opened. Many thanks to [Ferdynand Naczynski](https://github.com/nipsufn) for their detective work and for developing a fix.

## Version: 1.1-dev-199-g2b5490c
**Bug Fixes**
* Use the previous offset if a negative jitter for the first period.
* Fix a misleading comment.

**Enhancements**
* Tune the weights of offset additions and reductions to further reduce the offset errors in the initial adjustment period.

## Version: 1.1-dev-196-g9fc0501
**Enhancement**
* Finally (!) the suggestion made by [the0u](https://github.com/th0u) in [Issue #14]() has been acted upon and the suggested modifications made so that NQPTP will only listen to connections made to port 9000 coming from `localhost`. Thanks to [the0u](https://github.com/th0u) for the suggestion and the code. Thanks to [herrernst](https://github.com/herrernst) for the reminder!

## Version: 1.1-dev-195-g93f1e8a

**Enhancement**
* NQPTP has been simplified and is more resilient to adverse network conditions.

## Version: 1.1-dev-175-g264805d
Weird build numbers.

**Bug Fix**
* Only try to start a silent clock if no follow_ups have _ever_ been received from it.

## Version: 1.1-dev-168-g3444047
***Pesky Changes You Can't Ignore***

* **Important**. The Shared Memory Interface protocol that Shairport Sync and NQPTP use to communicate with one another has been updated to reflect changes in NQPTP's operation. Please update both NQPTP and Shairport Sync so that they both use the same version number -- 8.

**FYI**

* The ability to handle multiple instances of AirPlay-2-capable Shairport Sync on the same system has been removed. It seems that clients can not use this facility.

**Enhancements**
* Greatly simplify NQPTP by only monitoring PTP information coming from the client, ignoring all other PTP information.
* In addition to trying to restart a clock that is silent, also send a restart to a clock if the clock's grandmaster appears to have stopped.

## Version: 1.1-dev-186-g4e54f1b
**Bug Fixes**
* Reorder system header files includes to fix a compilation error.

## Version: 1.1-dev-166-g46a9f1b
* Update the wording in the INSTALL document to match the wording generated at the `autoreconf -fi` stage, so that `git` doesn't flag an altered document. Thanks to [David Leibovic](https://github.com/dasl-) for bringing this to notice.

## Version: 1.1-dev-161-g353093a
**Bug Fix**
* If a player (e.g. a HomePod mini) that was providing the master clock was removed from the set of devices playing, the new master clock retained out-of-date information about the old master clock. This could cause problems going to the next track or to a previous one, causing them not to be heard. Thanks (again!) to [Kristian Dimitrov](https://github.com/Kristian8606) for a precise description of how to cause the problem.

## Version: 1.1-dev-164-g086a123
**Enhancements**
* Improve the accuracy of the clock by including data from the `correctionField` part of a PTP message. Most of the time, this is a fraction of a millisecond, but sometimes it can be larger.
* If a clock timing sample is more than four seconds slow, treat it as the start of a new timing sequence rather than as an error in the current timing sequence.
* Try to restart a clock that stops incrementing towards the start of a timing sequence.

## Version: 1.1-dev-154-g608980e
**Bug Fix**
* Some times, if a PTP clock went to sleep and then woke up, NQPTP would not recognise the new timing data, and, literally, get stuck in the past (!). Getting the problem to manifest itself was difficult -- the clock in the source device (e.g. an iPhone) had to sleep and restart at just the wrong time to cause the problem. Thanks to [Kristian Dimitrov](https://github.com/Kristian8606), [vision4u2](https://github.com/vision4u2) and others.

## Version: 1.1-dev-150-g7af5673
**Bug Fix**
* Remove a noisy debug message that could fill the log. Thanks to [kevocl](https://github.com/kevocl) for the [report](https://github.com/mikebrady/shairport-sync/issues/1481).

## Version: 1.1-dev-142-g15b01c1
**Enhancement**
* Support for FreeBSD

## Version: 1.1-dev-131-g44d4086
***Pesky Change You Can't Ignore***

A change has been made the `nqptp` `systemd` service file, so before updating, please remove the existing service file with the following command:
```
# rm /usr/local/lib/systemd/system/nqptp.service
```
**Bug Fix**
* Remove the invalid `Provides` entry. Thanks to [David Crook](https://github.com/idcrook) for bring this to notice for Shairport Sync. It also applies to NQPTP.

## Version: 1.1-dev-124-g9a57e77
***Pesky Change You Can't Ignore***

A change has been made the `nqptp` `systemd` service file, so before updating, please remove the existing service file with the following command:
```
# rm /usr/local/lib/systemd/system/nqptp.service
```
**Enhancement**
* Always create a new SHM interface for every new shm address provided.
* Remove redundant code.
* Add a few debug messages.
* Enhance the service record to define the service provided.
* Quieten some chatty debug messages.

## Version: 1.1-dev-117-g7e3c2b7
**Dedicated client interfaces**
NQPTP has gone multi-client. Clients now specify a named SMI interface through which they can specify their own timing peers and through which PTP information for that group of clock peers is returned. Thus, multiple clients (e.g. multiple instances of Shairport Sync) can maintain synchrnoisation with their own individual clock groups.

## Version: 1.1-dev-108-ga378f07
**Enhancement**
* Ensure the shared memory interface is updated when mastership is removed.

## Version: 1.1-dev-107-g811524b
**Enhancement**
* Further simplify things by turning off history completely and by discarding any mastership history prior to becoming part of a (possibly new) timing peer list.

## Version: 1.1-dev-104-gd78c84a
**Enhancement**
* Make `nqptp` tolerant of longer gaps in the reception of messages from the master clock -- up to 300 seconds. This may be overkill, since messages are meant to arrive 8 times per second, but experience shows that rather long gaps can indeed occur.

## Version: 1.1-dev-102-gf678f82
**Enhancement**
* Try to improve the reliability of restarting a "silent clock" device, e.g. an Apple Silicon Mac or an AppleTV. Also turn off history (mostly) to see if we can make things simpler.

## Version: 1.1-dev-74-gf713183
**Enhancement**
* Add code to activate a PTP clock that has become effectively silent. This can happen to a PTP clock on an Apple Silicon Mac after it has been woken from sleep. It may happen elsewhere.
The new code begins and then rapidly terminates a clock mastership negotiation, and this causes the clock to become active.
This 'silent clock' is unexpected behaviour and may be a bug.

## Version: 1.1-dev-51-g812326a
***Pesky Change You Can't Ignore***

A change has been made to where the `nqptp` `systemd` service file is placed. If you are updating from a previous version of `nqptp`, please do the following before you update:
1. Disable the `nqptp` service as follows:
```
# systemctl disable nqptp
```
2. Remove the service file `nqptp.service` from the directory `/lib/systemd/system` (you'll need superuser privileges). A new service file will be installed in the correct location -- `/usr/local/lib/systemd/system` in Ubuntu 20.04 and Raspbian OS (Buster) -- during the `# make install` step.

After updating, re-enable the `nqptp` service as follows:
```
# systemctl enable nqptp
```

**Enhancement**
* Further modify `install-exec-hook` to also use the standard `$(libdir)` variable instead of a fixed location. Thanks to [FW](https://github.com/fwcd).

## Version: 1.1-dev-44-g827e624
* Modify `install-exec-hook` to use the standard `$DESTDIR` variable instead of the fixed location `/lib/systemd/`. This is to facilitate build environments that install into a separate directory (e.g. cross-compiling environments). Thanks to [HiFiBerry](https://github.com/hifiberry).

## Version: 1.1-dev-40-g6111d69
* Fix a crashing bug. Thanks to [ste94pz](https://github.com/ste94pz) for reporting and debugging.

## Version: 1.1-dev-36-g880b424
* Initial public version.
