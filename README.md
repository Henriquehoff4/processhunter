# ProcessHunter

[![CI](https://github.com/Henriquehoff4/processhunter/actions/workflows/ci.yml/badge.svg)](https://github.com/Henriquehoff4/processhunter/actions/workflows/ci.yml)

[Português](README.pt-BR.md)

A process manager and system monitor for Windows 11, written in C# with WPF and .NET 10. It shows what is using your CPU, memory, GPU, disk and network, and tries to explain what is slowing the PC down.

The interface is in English and Brazilian Portuguese, and follows the language of Windows.

## Screenshot

![Overview: CPU, RAM, GPU, cores, disk and network in real time](docs/screenshots/visao-geral.png)

*Screenshot of the Portuguese version.*

## What it does

### Monitoring

- **CPU:** total and per logical core, clock, threads and the ACPI thermal zone temperature when the hardware reports it.
- **Memory:** in use, available, commit charge and system cache.
- **GPU:** usage per Direct3D engine and video memory per process, from Windows counters. With an NVIDIA card it also reads temperature, power, clocks, fan and throttling through NVML.
- **Disk and network:** read and write rates, active time, queue length, latency, and download and upload speed.
- **Deep sensors:** per-core temperature, package power, voltages, fans, memory modules and drives, through LibreHardwareMonitorLib. This needs administrator rights and the [PawnIO](https://github.com/pawnsquad/PawnIO) driver, installed separately.

A value the hardware does not provide is shown as `—` or `N/A`. ProcessHunter does not estimate it.

### Processes

- Flat list or parent and child tree, with quick filters and search by name, PID, user, path or vendor.
- CPU, memory, GPU, video memory, disk, threads, handles, priority, uptime, user and digital signature for each process.
- End a process or its whole tree, change its priority, or open its folder. Critical Windows processes and ProcessHunter itself cannot be ended from the app.

### Bottleneck detector

- Warns about CPU or memory saturation, video memory running out, high temperatures, heavy background apps and apps that slow down startup.
- Finds likely memory leaks, using linear regression over time.
- Tells heavy work you started on purpose, such as After Effects, Blender or local AI models, apart from a real problem.

### History and extras

- Local history in JSON Lines, kept for 3, 7, 14 or 30 days, with the process behind each peak.
- Before and after comparison, to measure what opening an app costs.
- CSV and JSON export.
- Floating overlay, tray icon, a watch list, and a light mode that samples less often while a fullscreen game or 3D app is in front.

## Install

Download it from [Releases](https://github.com/Henriquehoff4/processhunter/releases).

It runs without administrator rights. What each permission level can and cannot read is in [LIMITATIONS_AND_PERMISSIONS.md](LIMITATIONS_AND_PERMISSIONS.md) (in Portuguese).

## Build from source

You need Windows and the .NET 10 SDK.

```
dotnet run --project src/ProcessHunter -c Release
```

To run the tests:

```
dotnet test tests/ProcessHunter.Tests -c Release
```

To build a single executable:

```
dotnet publish src/ProcessHunter/ProcessHunter.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

With a file named `portable.flag` next to the executable, the app keeps its data in a `data` folder beside it.

## Structure

- `src/ProcessHunter/Collectors`: data from `NtQuerySystemInformation`, PDH, NVML and LibreHardwareMonitorLib.
- `src/ProcessHunter/Core`: monitoring engine, models, settings and history.
- `src/ProcessHunter/Diagnostics`: bottleneck detector and leak analysis.
- `src/ProcessHunter/Controls`, `Dialogs`, `Themes`, `ViewModels`: the WPF interface.
- `src/ProcessHunter/Native`: Win32, NVML and the tray icon.
- `tests/ProcessHunter.Tests`: xUnit tests.
- `installer`: the graphical installer and an Inno Setup script.

## Contributing

Issues and pull requests are welcome, in English or Portuguese. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Reports from machines with AMD or Intel graphics help a lot, since the app has only been tested with an NVIDIA card.

## License

MIT. See [LICENSE](LICENSE). Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
