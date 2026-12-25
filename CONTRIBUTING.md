# Contributing to ProcessHunter

Thanks for your interest. Issues and pull requests can be in English or Portuguese. *Pode escrever em português.*

## Where to start

- Issues labeled [`good first issue`](https://github.com/Henriquehoff4/processhunter/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) are small and say which files to touch.
- The app has only been tested with an NVIDIA card. If you have an AMD or Intel GPU, a report of what works and what does not is already a contribution.
- For anything large, open an issue first so we can agree on the approach before you spend time on it.

## Setting up

You need Windows 10 or 11 and the .NET 10 SDK.

```
git clone https://github.com/Henriquehoff4/processhunter
cd processhunter
dotnet run --project src/ProcessHunter -c Release
```

The deep sensors also need administrator rights and the PawnIO driver. The rest of the app does not.

## Before you open a pull request

- `dotnet test tests/ProcessHunter.Tests -c Release` passes. GitHub runs it for every pull request.
- One subject per pull request.
- A bug fix comes with a test that fails without it, when it can be tested without special hardware.
- Interface changes come with a before and after screenshot.
- Say how you tested it, and on which CPU and GPU if you touched a collector.

If you used an AI tool, that is fine, as long as you read the code, tested it and can explain it.

## Things to keep in mind

- **Text on screen needs both languages.** In C#, write `Lang.Pick("English", "Português")`. In XAML, write `{l:Pick 'English', 'Português'}`. Set `PROCESSHUNTER_LANG` to `en` or `pt-BR` to see either one on any Windows. If you do not speak Portuguese, write the English and say so in the pull request.
- **Never invent a value.** If the hardware or the driver does not provide a reading, it stays empty and the interface shows `—` or `N/A`.
- **Do not name a specific card or processor in the interface.** Read the name from the system.
- **Critical processes stay protected.** A change to `ProcessActions` needs tests for what it blocks.
- The app must keep working without administrator rights.
- Collection runs in the background while people play and render, so avoid slow calls such as WMI in the main loop.

## Reporting a security problem

Please do not open a public issue. Use [private vulnerability reporting](https://github.com/Henriquehoff4/processhunter/security/advisories/new).

## License

By contributing, you agree that your work is released under the [MIT License](LICENSE).
