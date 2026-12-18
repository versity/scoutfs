Versity ScoutFS Release Notes
=============================

---
v1.37
\
*Dec 17, 2026*

Reduce the cluster lock contention of the creation of inodes using
O\_TMPFILE.  The scoutfs tmpfile method was acquiring a write mode
cluster lock on the parent directory while only reading its metadata.
Having it acquire a read mode can reduce cluster lock contention
significantly when users of O\_TMPFILE creation have a directory
hierarchy that naturally has them use the same parent directory across
the cluster.

Avoid failed page compaction attempts during allocation of the high
order metadata block cache.  The failed high order allocations fall back
to vmalloc so we can avoid a lot of expensive and pointless work trying
to compact fragmented pages before failure and the fallback.

---
v1.36
\
*Dec 4, 2026*

Avoid tasks getting livelocked trying to acquire a lock when
invalidations are pending.

Forbid the creation of directory entries in removed directories.  Due to
cache inconsistency between mounts, it was possible to create an entry
in a directory on one mount when the directory had been unlinked on
another mount.  The newly created entry wouldn't be removed as the
directory inode was destroyed, leaving a lingering unlinked inode that
was inaccessible and would never be removed.

Prevent pathological item cache patterns that could result in excessive
CPU use when reading a large file that was written by a remote mount.

Fix an accidental reduction in throughbout of buffered writes under
heavy load.

Fix a rare memory leak on unmount that required an exact number of
existing cached blocks.

Fix lock mode negotiation during replay that could lead to the client
and server disagreeing on the mode of a held lock.  This would trigger
assertions and was seen in testing.

Fix a race during connection shutdown that could lead to sending two
greetings during reconnection which is then treated as a protocol error
and breaks the connection.  This would manifest as clients hanging and
was seen in testing.

---
v1.35
\
*Oct 14, 2026*

Fix simple cases of cluster lock starvation between hosts.  It is now
more difficult for a very active host to prevent remote hosts from
acquiring busy locks.  This is visible in operations like ls being more
responsive while there is active use of inodes it visits.

Break up releasing file data and final inode deletion, which are both
extent truncating operations that don't promise atomicity, into more
lock acquisitions.  This gives other users of the lock a chance to make
progress while the large operation is ongoing.  As with the previous
fix, this makes things like ls a lot more responsive while these
operations are ongoing.

Fix the iomap direct and buffered I/O write paths to not expose the
internal ENOBUFS error to applications.  They now properly work with the
transaction engine to refill data allocators and continue writing.

Add a grace period while new servers come up before they fence previous
servers.  This gives servers which may be in the progress of shutting
down time to indicate that they've stopped to avoid being fenced.  These
spurious fencing cases could be reliably caused by interrupting and
restoring network connectivity.

Add the server\_data\_fill\_target mount option which can increase the
number of blocks provided for data allocation to each client
transaction.  This can allow more productive work to be done per
transaction, spending less time with an empty pipeline while the
transaction commit is in flight, especially at the higher end of write
bandwith.

Restore previous behaviour of regularly triggering background writeback
during buffered writes which was overlooked in the transition to use the
kernel's iomap facility.  This keeps memory pressure down and can result
in more consistent write bandwidth.

---
v1.34
\
*Sep 3, 2026*

Fix the server's incoming connection handling so that it doesn't trigger
fencing or shutdown from connections that don't get far enough in the
protocol negotiation to be associated with a client.  This stops port
scanners from disrupting service.

Add support for O\_DIRECT writes by using the iomap facility for IO.
This can significantly improve large write performance.

---
v1.33
\
*July 24, 2026*

Remove support for RHEL 7 kernels.

Reduce the default TCP client timeout value to 24 seconds. This value
results in a more stable leader transition, especially when multiple
scoutfs filesystems are deployed on the same nodes.

Fix a potential commit stall when both meta allocator freed head
blocks are near full. The commit would stall an active mount and
wedge at mount time with the same condition.

Fix locking in handling fence requests and fence lifecycle, and
gracefully handle multiple incoming fence requests for the same RID.

---
v1.32
\
*June 2, 2026*

Fix writing POSIX ACLs over NFS mounts that export the scoutfs
filesystem.

Add support for kernels in the RHEL 9.8 minor release.

Reduce unneeded block allocation when data\_prealloc\_contig\_only was
set to 0. This will help achieve more efficient data space usage when
writing small files.

---
v1.31
\
*May 5, 2026*

Fix race between modifying quota rules and internal reading of the rules
that tripped an assertion.

Fix a bug that could skip merging totl items under specific heavy write
loads.  This could lead to merged totl items incorrectly tracking the
sum of all the contributing totl xattrs.

Fix many small low risk bugs in error paths that were found with code
analysis and testing.

---
v1.30
\
*Apr 21, 2026*

Fix a problem reading the accumulated totals of contributing .totl.
xattrs when log merging is in progress.  The problem would have readers
of the totals calculate the sums incorrectly.

Fix a problem updating quota rules.  There was a race where updates
could be corrupted if they happened while a transaction was being
written.

Fix a problem deleting files with .indx. xattrs.  The internal indexing
metadata wouldn't be properly deleted so the files would still claim to
be present and visible in the index, though the file no longer existed.

---
v1.29
\
*Mar 25, 2026*

Add a repair mechanism for mount logs that weren't properly resolved as
mounts left the cluster.  The presence of these logs prevents log
merging from making forward progress and the backlog of logs over time
can cause operations to slow to a crawl.  With the repair mechanism in
place the orphaned logs don't stop merging and operations proceed as
usual.

Add an ioctl for turning offline unmapped file regions into sparse
regions.

---
v1.28
\
*Feb 5, 2026*

Fix a bug that lead to incorrect negative caching of ACL entries
starting in version 9.6 of distribution kernels in the enterprise linux
family.  This would manifest as ACLs seemingly disappearing,
particularly default ACLs on directories.  The persistent ACLs always
existed but because of internal API incompatibility some readers
couldn't see them and would cache that they didn't exist.

---
v1.27
\
*Jan 15, 2026*

Switch away from using the general VM cache reclaim machinery to reduce
idle cluster locks in the client.  The VM treated locks like a cache and
let many accumulate, presuming that it would be efficient to free them
in batches.  Lock freeing requires network communication so this could
result in enormous backlogs in network messages (on the order of
hundreds of thousands) and could result in signifcant delays of other
network messaging.

Fix inefficient network receive processing while many messages are in
the send queue.  This consumed sufficient CPU to cause significant
stalls, perhaps resulting in hung task warning messages due to delayed
lock message delivery.

Fix a server livelock case that could happen while committing client
transactions that contain a large amount of freed file data extents.
This would present as client tasks hanging and a server task spinning
consuming cpu.

Fix a rare server request processing failure that doesn't deal with
retransmission of a request that a previous server partially processed.
This would present as hung client tasks and repeated "error -2
committing log merge: getting merge status item" kernel messages.

Fix an unneccessary server shutdown during specific circumstances in
client lock recovery.  The shutdown was due to server state and was
ultimately harmless.  The next server that started up would proceed
accordingly.

---
v1.26
\
*Nov 17, 2025*

Add the ino\_alloc\_per\_lock mount option.  This changes the number of
inode numbers allocated under each cluster lock and can alleviate lock
contention for some patterns of larger file creation.

Add the tcp\_keepalive\_timeout\_ms mount option.  This can enable the
system to survive longer periods of networking outages.

Fix a rare double free of internal btree metadata blocks when merging
log trees.  The duplicated freed metadata block numbers would cause
persistent errors in the server, preventing the server from starting and
hanging the system.

Fix the data\_wait interface to not require the correct data\_version of
the inode when raising an error.  This lets callers raise errors when
they're unable to recall the details of the inode to discover its
data\_version.

Change scoutfs to more aggressively reclaim cached memory when under
memory pressure.  This makes scoutfs behave more like other kernel
components and it integrates better with the reclaim policy heuristics
in the VM core of the kernel.

Change scoutfs to more efficiently transmit and receive socket messages.
Under heavy load this can process messages sufficiently more quickly to
avoid hung task messages for tasks that were waiting for cluster lock
messages to be processed.

Fix faulty server block commit budget calculations that were generating
spurious "holders exceeded alloc budget" console messages.

---
v1.25
\
*Jun 3, 2025*

Fix a bug that could cause indefinite retries of failed client commits.
Under specific error conditions the client and server's understanding of
the current client commit could get out of sync.  The client would retry
commits indefinitely that could never succeed.  This manifested as
infinite "critical transaction commit failure" messages in the kernel
log on the client and matching "error <nr> committing client logs" on
the server.

Fix a bug in a specific case of server error handling that could result
in sending references to unwritten blocks to the client.  The client
would try to read blocks that hadn't been written and return spurious
errors.  This was seen under low free space conditions on the server and
resulted in error messages with error code 116 (The errno enum for
ESTALE, the client's indication that it couldn't read the blocks that it
expected.)

---
v1.24
\
*Mar 14, 2025*

Add support for coherent read and write mmap() mappings of regular file
data between mounts.

Fix a bug that was causing scoutfs utilities to parse and change some
file names before passing them on to the kernel for processing.  This
fixes spurious scoutfs command errors for files with the offending
patterns in their names.

Fix a bug where rename wasn't updating the ctime of the inode at the
destination name if it existed.

---
v1.23
\
*Dec 11, 2024*

Add support for kernels in the RHEL 9.5 minor release.

---
v1.22
\
*Nov 1, 2024*

Add support for building against the RHEL9 family of kernels.

Fix failure of the setattr\_more ioctl() to set the attributes of a
zero-length file when restoring.

Fix support for POSIX ACLs in the RHEL8 and later family of kernels.

Fix a race condition in the lock server that could drop lock requests
under heavy load and cause cluster lock attempts to hang.

---
v1.21
\
*Jul 1, 2024*

This release adds features that rely on incompatible changes to
structure the file system.  The process of advancing the format version
to enable these features is described in scoutfs(5).

Added the ".indx." extended attribute tag which can be used to determine
the sorting of files in a global index.

Added ScoutFS quotas which let rules define file size and count limits
in terms of ".totl." extended attribute totals.

Added the project ID file attribute which is inherited from parent
directories on creation.  ScoutFS quota rules can reference project IDs.

Add a retention attribute for files which prevents modification once
enabled.

---
v1.20
\
*Apr 22, 2024*

Minor changes to packaging to better support "weak" module linking of
the kernel module, and to including git hashes in the built package.  No
changes in runtime behaviour.

---
v1.19
\
*Jan 30, 2024*

Added the log\_merge\_wait\_timeout\_ms mount option to set the timeout
for creating log merge operations.  The previous timeout, now the
default, was too short for some systems and was resulting in consistent
timeouts which created an excessive number of log trees waiting to be
merged.

Improved performance of many in-mount server operations when there are a
large number of log trees waiting to be merged.

---
v1.18
\
*Nov 7, 2023*

Fixed a bug where background srch file compaction could stop making
forward progress if a partial compaction operation was committed at a
specific byte offset in a block.  This would cause srch file searches to
be progressively more expensive over time.  Once this fix is running
background compaction will resume, bringing the cost of searches back
down.

---
v1.17
\
*Oct 23, 2023*

Add support for EL8 generation kernels.

---
v1.16
\
*Oct 4, 2023*

Fix an issue where the server could hang on startup if its persistent
allocator structures were left in a specific degraded state by the
previously active server.

---
v1.15
\
*Jul 17, 2023*

Process log btree merge splicing in multiple commits.  This prevents a
rare case where pending log merge completions contain more work than can
be done in a single server commit, causing the server to trigger an
assert shortly after starting.

Fix spurious EINVAL from data writes when data\_prealloc\_contig\_only was
set to 0.

---
v1.14
\
*Jun 29, 2023*

Add get\_referring\_entries ioctl for getting directory entries that
refer to an inode.

Fix excessive CPU use in the move\_blocks interface when moving a large
number of extents.

Reduce fragmented data allocation when contig\_only prealloc is not in
use by more consistently allocating multi-block extents within each
aligned prealloc region.

Avoid rare deadlock in metadata block cache recalim under both heavy
load and memory pressure.

Fix crash when using quorum\_heartbeat\_timeout\_ms mount option.

---
v1.13
\
*May 19, 2023*

Add the quorum\_heartbeat\_timeout\_ms mount option to set the quorum
heartbeat timeout.

Change some task prioritization and allocation behavior of the quorum
agent to help reduce delays in sending and receiving heartbeat messages.

---
v1.12
\
*Apr 17, 2023*

Add the prepare-empty-data-device scoutfs command.  A data device can be
unused when no files have data blocks, perhaps because they're archived
and offline.  In this case the data device can be swapped out for
another device without changes to the metadata device.

Fix an oversight which limited inode timestamps to second granularity
for some operations.  All operations now record timestamps with full
nanosecond precision.

Fix spurious ENOENT failures when renaming from other directories into
the root directory.

---
v1.11
\
*Feb 2, 2023*

Fixed a free extent processing error that could prevent mount from
proceeding when free data extents were sufficiently fragmented.  It now
properly handle very fragmented free extent maps.

Fixed a statfs server processing race that could return spurious errors
and shut down the server.  With the race closed statfs processing is
reliable.

Fixed a rare livelock in the move\_blocks ioctl.  With the right
relationship between ioctl arguments and eventual file extent items the
core loop in the move\_blocks ioctl could get stuck looping on an extent
item and never return.  The loop exit conditions were fixed and the loop
will always advance through all extents.

Changed the 'print' scoutfs commands to flush the block cache for the
devices.  It was inconvenient to expect cache flushing to be a separate
step to ensure consistency with remote node writes.

---
v1.10
\
*Dec 7, 2022*

Fixed a potential directory entry cache management deadlock that could
occur when many nodes performed heavy metadata write loads across shared
directories and their child subdirectories.  The deadlock could halt
invalidation progress on a node which could then stop use of locks that
needed invalidation on that node which would result in almost all tasks
hanging on those locks that would never make progress. 

Fixed a circumstance where metadata change sequence index item
modification could leave behind old stale metadata sequence items.  The
duplication case required concurrent metadata updates across mounts with
particular open transaction patterns so the duplicate items are rare.
They resulted in a small amount of additional load when walking change
indexes but had no effect on correctness.

Fixed a rare case where sparse file extension might not write partial
blocks of zeros which was found in testing.  This required using
truncate to extend files past file sizes that end in partial blocks
along with the right transaction commit and memory reclaim patterns.
This never affected regular non-sparse files nor files prepopulated with
fallocate.

---
v1.9
\
*Oct 29, 2022*

Fix VFS cached directory entry consistency verification that could cause
spurious "no such file or directory" (ENOENT) errors from rename over
NFS under certain conditions.  The problem was only every with the
consistency of in-memory cached dentry objects, persistent data was
correct and eventual eviction of the bad cached objects would stop
generating the errors.

---
v1.8
\
*Oct 18, 2022*

Add support for Linux POSIX Access Control Lists, as described in
acl(5).  Mount options are added to enable ("acl") and disable ("noacl")
support.  The default is to support ACLs.  ACLs are stored in the
existing extended attribute scheme so adding support is does not require
a format change.

Add options to control data extent preallocation.  The default behavior
does not change.  The options can relax the limits on preallocation
which will then trigger under more write patterns and increase the risk
of preallocated space which is never used.  The options are described in
scoutfs(5).

---
v1.7
\
*Aug 26, 2022*

* **Fixed possible persistent errors moving freed data extents**
\
  Fixed a case where the server could hit persistent errors trying to
  move a client's freed extents in one commit.  The client had to free
  a large number of extents that occupied distant positions in the
  global free extent btree.  Very large fragmented files could cause
  this.  The server now moves the freed extents in multiple commits and
  can always ensure forward progress.

* **Fixed possible persistent errors from freed duplicate extents**
\
  Background orphan deletion wasn't properly synchronizing with
  foreground tasks deleting very large files.  If a deletion took long
  enough then background deletion could also attempt to delete inode items
  while the deletion was making progress.  This could create duplicate
  deletions of data extent items which causes the server to abort when
  it later discovers the duplicate extents as it merges free lists.

---
v1.6
\
*Jul 7, 2022*

* **Fix memory leaks in rare corner cases**
\
  Analysis tools found a few corner cases that leaked small structures,
  generally around error handling or startup and shutdown.

* **Add --skip-likely-huge scoutfs print command option**
\
  Add an option to scoutfs print to reduce the size of the output
  so that it can be used to see system-wide metadata without being
  overwhelmed by file-level details.

---
v1.5
\
*Jun 21, 2022*

* **Fix persistent error during server startup**
\
  Fixed a case where the server would always hit a consistent error on
  seartup, preventing the system from mounting.  This required a rare
  but valid state across the clients.

* **Fix a client hang that would lead to fencing**
\
  The client module's use of in-kernel networking was missing annotation
  that could lead to communication hanging.  The server would fence the
  client when it stopped communicating.  This could be identified by the
  server fencing a client after it disconnected with no attempt by the
  client to reconnect.

---
v1.4
\
*May 6, 2022*

* **Fix possible client crash during server failover**
\
  Fixed a narrow window during server failover and lock recovery that
  could cause a client mount to believe that it had an inconsistent item
  cache and panic.  This required very specific lock state and messaging
  patterns between multiple mounts and multiple servers which made it
  unlikely to occur in the field.

---
v1.3
\
*Apr 7, 2022*

* **Fix rare server instability under heavy load**
\
  Fixed a case of server instability under heavy load due to concurrent
  work fully exhausting metadata block allocation pools reserved for a
  single server transaction.  This would cause brief interruption as the
  server shutdown and the next server started up and made progress as
  pending work was retried.

* **Fix slow fencing preventing server startup**
\
  If a server had to process many fence requests with a slow fencing
  mechanism it could be interrupted before it finished.  The server
  now makes sure heartbeat messages are sent while it is making progress
  on fencing requests so that other quorum members don't interrupt the
  process.

* **Performance improvement in getxattr and setxattr**
\
  Kernel allocation patterns in the getxattr and setxattr
  implementations were causing significant contention between CPUs.  Their
  allocation strategy was changed so that concurrent tasks can call these
  xattr methods without degrading performance.

---
v1.2
\
*Mar 14, 2022*

* **Fix deadlock between fallocate() and read() system calls**
\
  Fixed a lock inversion that could cause two tasks to deadlock if they
  performed fallocate() and read() on a file at the same time.   The
  deadlock was uninterruptible so the machine needed to be rebooted.  This
  was relatively rare as fallocate() is usually used to prepare files
  before they're used.

* **Fix instability from heavy file deletion workloads**
\
  Fixed rare circumstances under which background file deletion cleanup
  tasks could try to delete a file while it is being deleted by another
  task.  Heavy load across multiple nodes, either many files being deleted
  or large files being deleted, increased the chances of this happening.
  Heavy staging could cause this problem because staging can create many
  internal temporary files that need to be deleted.

---
v1.1
\
*Feb 4, 2022*


* **Add scoutfs(1) change-quorum-config command**
\
  Add a change-quorum-config command to scoutfs(1) to change the quorum
  configuration stored in the metadata device while the file system is
  unmounted.   This can be used to change the mounts that will
  participate in quorum and the IP addresses they use.

* **Fix Rare Risk of Item Cache Corruption**
\
  Code review found a rare potential source of item cache corruption.
  If this happened it would look as though deleted parts of the filesystem
  returned, but only at the time they were deleted.  Old deleted items are
  not affected.  This problem only affected the item cache, never
  persistent storage.  Unmounting and remounting would drop the bad item
  cache and resync it with the correct persistent data.

---
v1.0
\
*Nov 8, 2021*


* **Initial Release**
\
  Version 1.0 marks the first GA release.
