# sheepdog-sensor.sys: the kernel driver

The version now is **1.1.0.0** (ABI 3). What the driver and the agent agree on is in
[src/sheepdog_sensor.h](../src/sheepdog_sensor.h).

**The driver does not cut the network.** The agent does that in user mode, so a change to it never needs a new
driver signature.

## As little as possible in the kernel

The driver does two things:

- **It collects.** The start and end of processes, threads made in other processes, opening a process with dangerous
  rights, writes to the registry, and the making and renaming of files go into a buffer of a fixed size. The agent
  fetches them. The start of a process also names the process that really made it, not only the parent, which the
  maker can choose. Loads of modules (DLLs and drivers) can be collected too, but there are many, so they are off until
  the agent asks.
- **It ends a process when it is told to.** It refuses, whoever asks, a process whose end would take Windows down, and
  a process that Windows protects (such as the service of Microsoft Defender).

What is collected can be tuned: the kinds of events, the rights that count as dangerous, the places in the registry,
the size of the buffer, and whether only drivers are reported among the modules. That changes only what is
watched, never what the driver can do.

Reading, matching against the rules and deciding all happen in the agent (`sheepdog.exe`).

## How it avoids stopping Windows

- Nothing waits inside a callback, and only blocks of a fixed size are allocated. When the buffer is full the oldest
  event is dropped and counted (`SD_IOCTL_GET_DROPPED`).
- There are no pending IRPs and no cancel routines: the agent comes and asks.
- The IOCTLs are `METHOD_BUFFERED`, so the kernel never touches a pointer of the caller. Lengths and values are checked first.
- On unload it waits for the commands in progress, takes all callbacks off, and only then frees the buffer.
- Only SYSTEM and Administrators can open the device.

## Files

| File | What it is |
|---|---|
| `driver.c` | the driver |
| `version.h` | the version (the one place to change it, with `DriverVer` in the INF) |
| `sheepdog-sensor.rc` | the version shown in the properties of the file |
| `sheepdog-sensor.inf` | the INF (x64 and ARM64) |
| `build-driver.bat` | the build, the static checks (`analyze`), and the checks that need no loading (`hostcheck`) |
| `host-check.py` | takes the code of the buffer and of the input checks out of `driver.c`, for `hostcheck` |
| `make-submission.ps1` | makes the cab to submit to Partner Center |
| `vm-isolation-test.ps1` | the checks on a running Windows (only inside a virtual machine for testing) |
| `../src/sheepdog_sensor.h` | what the driver and the agent agree on |

## Build

You need the C++ build tools of Visual Studio 2022 (x64 and ARM64) and WDK 10.0.26100.

```powershell
cmd /c "driver\build-driver.bat"
```

This makes `sheepdog-sensor.sys` and `sheepdog-sensor.pdb` in `driver\build\amd64\` and `driver\build\arm64\`.

```powershell
cmd /c "driver\build-driver.bat analyze"
```

The static checks (`/analyze` of MSVC with the WDK's checks for drivers). A warning makes it fail.

```powershell
cmd /c "driver\build-driver.bat hostcheck"
```

Tries the buffer, the list of watched places and the checks of the configuration in user mode, without loading the
driver (needs Python).

## Only in a virtual machine for testing

**A mistake in an unfinished driver means a blue screen. Never load it on a PC you work with.** On the PC you
develop on, do not run code that sends commands to `\\.\sheepdogsensor` either, test programs included.

The order of the checks is at the top of `vm-isolation-test.ps1`. Run it one line at a time.

## To deliver it

A test signature is only for testing. To deliver a driver, sign the cab with an EV certificate of your own and
submit it to Microsoft's Partner Center (attestation signing).
