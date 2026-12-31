import Darwin

/// Runs a child that may talk to the user (ssh, sudo, brew) and waits for it.
/// Returns nil when it could not be started, else its exit code, or 128 plus the
/// signal that ended it.
///
/// Foundation's `Process` puts its child in a process group of its own, which is
/// not the terminal's foreground group. The kernel stops such a child as soon as
/// it asks for a password or a host key, before the question is even shown. This
/// child stays in our group and gets our standard descriptors, nothing else.
///
/// Being in one group also means that Ctrl-C and Ctrl-\ reach us and the child.
/// `ignoringInterrupts` keeps us alive while the child runs, as system(3) does,
/// for a caller that still has work to do afterwards.
func runForegroundProcess(
  _ executable: String, _ arguments: [String], ignoringInterrupts: Bool = false
) -> Int32? {
  var actions: posix_spawn_file_actions_t?
  var attributes: posix_spawnattr_t?
  posix_spawn_file_actions_init(&actions)
  posix_spawnattr_init(&attributes)
  defer {
    posix_spawn_file_actions_destroy(&actions)
    posix_spawnattr_destroy(&attributes)
  }
  for descriptor in [STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO] {
    posix_spawn_file_actions_addinherit_np(&actions, descriptor)
  }
  // No other descriptor, and default signal handling whatever ours is.
  var defaults = sigset_t()
  var mask = sigset_t()
  sigfillset(&defaults)
  sigemptyset(&mask)
  posix_spawnattr_setsigdefault(&attributes, &defaults)
  posix_spawnattr_setsigmask(&attributes, &mask)
  posix_spawnattr_setflags(
    &attributes,
    Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))

  var argv = ([executable] + arguments).map { strdup($0) }
  argv.append(nil)
  defer { for argument in argv { free(argument) } }

  let interrupts = ignoringInterrupts ? [SIGINT, SIGQUIT] : []
  let previous = interrupts.map { signal($0, SIG_IGN) }
  defer { for (number, handler) in zip(interrupts, previous) { signal(number, handler) } }

  var child: pid_t = 0
  guard posix_spawn(&child, executable, &actions, &attributes, argv, environ) == 0 else {
    return nil
  }
  while true {
    var status: Int32 = 0
    if waitpid(child, &status, WUNTRACED) < 0 {
      guard errno == EINTR else { return 70 }
      continue
    }
    // WIFSTOPPED, WTERMSIG and WEXITSTATUS, which Swift does not import.
    let signal = status & 0x7F
    if signal == 0x7F {
      // ssh's `~^Z` stops only ssh. Stop with it, so that the shell takes over;
      // `fg` continues both. Ctrl-Z stopped us too, and by now both run again.
      if processIsStopped(child) { kill(getpid(), SIGSTOP) }
      continue
    }
    return signal == 0 ? (status >> 8) & 0xFF : 128 + signal
  }
}

private func processIsStopped(_ pid: pid_t) -> Bool {
  var info = proc_bsdinfo()
  let size = Int32(MemoryLayout<proc_bsdinfo>.size)
  return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size
    && info.pbi_status == UInt32(SSTOP)
}

/// Opens /dev/null for each standard descriptor the caller closed. Otherwise the
/// next file we open takes its number and a child would get that file as its
/// input or output.
func openMissingStandardDescriptors() {
  for descriptor in [STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO]
  where fcntl(descriptor, F_GETFD) < 0 && errno == EBADF {
    let opened = open("/dev/null", O_RDWR)
    if opened >= 0, opened != descriptor {
      dup2(opened, descriptor)
      close(opened)
    }
  }
}

/// Lets only the signal monitor act on terminal signals in the process that owns
/// a tunnel. It shares the terminal with ssh, so Ctrl-C, Ctrl-\ and a closed
/// terminal reach it; outside the monitored part they must not end it either,
/// before it has written the receipt of its cleanup. A signal that arrives
/// before the monitor starts also ends ssh, which ends the tunnel's stream.
func protectTunnelOwnerFromSignals() {
  for number in tunnelOwnerSignals { signal(number, SIG_IGN) }
}

/// The signals that ask a tunnel owner to clean up and stop.
let tunnelOwnerSignals = [SIGHUP, SIGINT, SIGQUIT, SIGTERM]
