using ProcessHunter.Core;

namespace ProcessHunter.Diagnostics;

public sealed class LeakResult
{
    public bool Suspected;
    public double GrowthBytes, SlopeBytesPerMin, R2, MonotonicRatio, WindowMinutes;
    public string Reason = "";
}

/// <summary>Detecção de crescimento persistente de memória (heurística; nunca prova um vazamento).</summary>
public static class LeakAnalysis
{
    public static LeakResult Analyze(float[] bytes, double stepSeconds, double minWindowMinutes = 10, double minGrowthBytes = 150e6, double minGrowthRatio = 0.2)
    {
        var r = new LeakResult();
        int n = bytes.Length;
        r.WindowMinutes = n * stepSeconds / 60.0;
        if (r.WindowMinutes < minWindowMinutes) { r.Reason = Lang.Pick("Observation window is not long enough", "Janela de observação insuficiente"); return r; }

        double sx = 0, sy = 0, sxx = 0, sxy = 0, syy = 0;
        int up = 0, down = 0;
        for (int i = 0; i < n; i++)
        {
            double x = i * stepSeconds / 60.0, y = bytes[i];
            sx += x; sy += y; sxx += x * x; sxy += x * y; syy += y * y;
            if (i > 0) { if (bytes[i] > bytes[i - 1] * 1.0005) up++; else if (bytes[i] < bytes[i - 1] * 0.995) down++; }
        }
        double den = n * sxx - sx * sx;
        if (den <= 0) return r;
        double slope = (n * sxy - sx * sy) / den;
        double varY = n * syy - sy * sy;
        double r2 = varY <= 0 ? 0 : Math.Pow(n * sxy - sx * sy, 2) / (den * varY);
        double first = Avg(bytes, 0, Math.Max(1, n / 10)), last = Avg(bytes, n - Math.Max(1, n / 10), n);
        r.GrowthBytes = last - first; r.SlopeBytesPerMin = slope; r.R2 = r2;
        r.MonotonicRatio = (up + down) == 0 ? 0 : (double)up / (up + down);

        bool growth = r.GrowthBytes >= minGrowthBytes && first > 0 && r.GrowthBytes / first >= minGrowthRatio;
        // Crescimento persistente: ajuste linear forte, poucas quedas relevantes (um app que libera memória periodicamente não é vazamento).
        r.Suspected = growth && slope > 0 && r2 >= 0.85 && down <= Math.Max(1, n / 25);
        r.Reason = r.Suspected ? Lang.Pick("Continuous growth without relevant releases", "Crescimento contínuo sem liberações relevantes") :
                   !growth ? Lang.Pick("Growth below the threshold", "Crescimento abaixo do limiar") : Lang.Pick("Memory goes up and down, a pattern that fits a cache or garbage collection", "Memória oscila/libera — padrão compatível com cache ou coleta de lixo");
        return r;
    }

    static double Avg(float[] a, int s, int e) { double t = 0; for (int i = s; i < e; i++) t += a[i]; return e > s ? t / (e - s) : 0; }
}

public sealed class SystemRings
{
    public readonly Ring Cpu = new(3600), Mem = new(3600), Gpu = new(3600), Vram = new(3600), DiskBusy = new(3600), NetPct = new(3600),
        DiskRead = new(3600), DiskWrite = new(3600), NetDown = new(3600), NetUp = new(3600), CpuTemp = new(3600), GpuTemp = new(3600),
        GpuPower = new(3600), Commit = new(3600), DiskLatency = new(3600),
        CpuPkgTemp = new(3600), CpuPkgPower = new(3600), FanMax = new(3600);
}

public sealed class DetectorInput
{
    public SystemSample Sys = null!;
    public IReadOnlyList<ProcSample> Procs = Array.Empty<ProcSample>();
    public SystemRings Rings = null!;
    public Settings Settings = new();
    public double IntervalSec = 1;
    public DateTime Now = DateTime.Now;
}

/// <summary>Motor de regras com histerese: um achado só aparece após persistir, e some após cessar. Explica, mostra evidências e sugere ações.</summary>
public sealed class BottleneckDetector
{
    readonly Dictionary<string, DateTime> _since = new();
    readonly Dictionary<string, Finding> _active = new();
    readonly List<Finding> _resolved = new();
    public double ClearAfterSeconds = 15;

    static readonly HashSet<string> Ignore = new(StringComparer.OrdinalIgnoreCase) { "System", "Ociosidade do Sistema", "System Idle Process", "Registry", "Memory Compression", "MemCompression", "Secure System" };

    /// <summary>Notas de contexto: explicam por que certos consumos costumam ser legítimos.</summary>
    static readonly Dictionary<string, string> Notes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["MsMpEng.exe"] = Lang.Pick("This is the Microsoft Defender antivirus. Scheduled scans raise CPU/disk use for a while; that is expected.", "É o antivírus Microsoft Defender. Varreduras agendadas elevam CPU/disco temporariamente; é comportamento esperado."),
        ["TiWorker.exe"] = Lang.Pick("Windows update installer (Windows Update). It usually finishes on its own.", "Instalador de atualizações do Windows (Windows Update). Costuma terminar sozinho."),
        ["TrustedInstaller.exe"] = Lang.Pick("Windows service that installs updates.", "Serviço de instalação de atualizações do Windows."),
        ["SearchIndexer.exe"] = Lang.Pick("Windows search indexer; it works harder after large changes to files.", "Indexador de pesquisa do Windows; trabalha mais após mudanças grandes em arquivos."),
        ["vmmem"] = Lang.Pick("Virtual machine memory (WSL2/Hyper-V). How much it uses is set by the VMs; adjust the .wslconfig file if needed.", "Memória da máquina virtual (WSL2/Hyper-V). O consumo é definido pelas VMs; ajuste o arquivo .wslconfig se necessário."),
        ["vmmemWSL"] = Lang.Pick("WSL2 memory. Adjust the limits in .wslconfig.", "Memória do WSL2. Ajuste limites em .wslconfig."),
        ["dwm.exe"] = Lang.Pick("Windows window compositor; its GPU use grows with the number and animation of windows and monitors.", "Compositor de janelas do Windows; usa GPU proporcional à quantidade/animação de janelas e monitores."),
        ["chrome.exe"] = Lang.Pick("Browser with several processes (tabs/extensions). The total adds up several processes.", "Navegador com múltiplos processos (abas/extensões). O total soma vários processos."),
        ["msedge.exe"] = Lang.Pick("Browser with several processes (tabs/extensions). The total adds up several processes.", "Navegador com múltiplos processos (abas/extensões). O total soma vários processos."),
        ["firefox.exe"] = Lang.Pick("Browser with several processes (tabs/extensions).", "Navegador com múltiplos processos (abas/extensões)."),
    };

    static readonly string[] HeavyByDesign =
    {
        "afterfx", "aerender", "adobe media encoder", "premiere", "photoshop", "blender", "ffmpeg", "handbrake", "davinci", "resolve",
        "ollama", "llama", "lm studio", "lmstudio", "comfyui", "python", "stable", "obs64", "unrealeditor", "unity", "cinebench", "7z", "winrar"
    };

    public static string? NoteFor(string name) => Notes.TryGetValue(name, out var n) ? n : null;

    public static bool IsHeavyByDesign(string name)
    {
        var l = name.ToLowerInvariant();
        return HeavyByDesign.Any(h => l.Contains(h));
    }

    public IReadOnlyList<Finding> Active => _active.Values.OrderByDescending(f => f.Severity).ThenBy(f => f.FirstSeen).ToList();
    public IReadOnlyList<Finding> Resolved => _resolved;

    public List<Finding> Evaluate(DetectorInput inp)
    {
        var cands = new List<(Finding F, double HoldSec)>();
        Rules(inp, cands);
        var seen = new HashSet<string>();
        var newly = new List<Finding>();
        foreach (var (f, hold) in cands)
        {
            if (!seen.Add(f.Key)) continue;
            if (!_since.TryGetValue(f.Key, out var since)) _since[f.Key] = since = inp.Now;
            if ((inp.Now - since).TotalSeconds < hold && !_active.ContainsKey(f.Key)) continue;
            f.LastSeen = inp.Now;
            if (_active.TryGetValue(f.Key, out var ex))
            {
                f.FirstSeen = ex.FirstSeen;
                _active[f.Key] = f;
            }
            else { f.FirstSeen = inp.Now; _active[f.Key] = f; newly.Add(f); }
        }
        foreach (var k in _since.Keys.Where(k => !seen.Contains(k)).ToList())
        {
            if (_active.TryGetValue(k, out var f) && (inp.Now - f.LastSeen).TotalSeconds < ClearAfterSeconds) continue;
            _since.Remove(k);
            if (_active.Remove(k, out var gone)) { gone.Active = false; _resolved.Insert(0, gone); if (_resolved.Count > 200) _resolved.RemoveAt(_resolved.Count - 1); }
        }
        return newly;
    }

    // ---------- helpers ----------
    static double AvgTail(Ring r, int n)
    {
        var t = r.Tail(n); if (t.Length < Math.Max(2, n * 0.7)) return 0;
        double s = 0; foreach (var v in t) s += v; return s / t.Length;
    }

    static string P(ProcSample p) => $"{p.Name} (PID {p.Pid})";

    void Rules(DetectorInput i, List<(Finding, double)> c)
    {
        var s = i.Sys; var st = i.Settings; var R = i.Rings;
        int n30 = Math.Max(3, (int)(30 / i.IntervalSec)), n60 = Math.Max(5, (int)(60 / i.IntervalSec)), n15 = Math.Max(3, (int)(15 / i.IntervalSec));
        var procs = i.Procs.Where(p => !Ignore.Contains(p.Name)).ToList();
        var fg = s.ForegroundPid;

        // ---- saturação de CPU ----
        double cpu30 = AvgTail(R.Cpu, n30);
        if (cpu30 >= st.CpuWarnPercent)
        {
            var top = procs.OrderByDescending(p => p.Cpu).Take(3).ToList();
            c.Add((new Finding
            {
                Key = "sat-cpu", Severity = Severity.Warning, Category = "CPU", Title = Lang.Pick("CPU saturated", "CPU saturada"),
                Explanation = Lang.Pick($"The CPU averaged {cpu30:0}% over the last 30 s. When every core is busy the system can stutter, but this is normal while rendering and compiling.", $"A CPU ficou em média {cpu30:0}% nos últimos 30 s. Quando todos os núcleos estão ocupados, o sistema pode engasgar, mas isso é normal durante renders e compilações."),
                Evidence = top.Select(p => Lang.Pick($"{P(p)}: {p.Cpu:0.0}% of the CPU", $"{P(p)}: {p.Cpu:0.0}% da CPU")).Prepend(Lang.Pick($"30 s average: {cpu30:0}% across {s.CpuCores.Length} logical threads", $"Média 30 s: {cpu30:0}% em {s.CpuCores.Length} threads lógicos")).ToList(),
                Suggestions = new() { Lang.Pick("If this is not a heavy task you started, end or pause the top consumer listed.", "Se não for uma tarefa pesada intencional, finalize ou pause o maior consumidor listado."), Lang.Pick("Lower the priority of background tasks (Low/Below normal).", "Reduza a prioridade de tarefas em segundo plano (Baixa/Abaixo do normal)."), Lang.Pick("Check that temperature is not making the CPU slow down.", "Verifique se a temperatura não está causando redução de frequência.") },
                LikelyExpected = top.Count > 0 && (top[0].Pid == fg || IsHeavyByDesign(top[0].Name))
            }, 10));
        }

        // ---- RAM ----
        double mem30 = AvgTail(R.Mem, n30);
        if (mem30 >= st.RamWarnPercent)
        {
            var top = procs.OrderByDescending(p => p.Private).Take(3).ToList();
            c.Add((new Finding
            {
                Key = "sat-mem", Severity = mem30 >= 95 ? Severity.Critical : Severity.Warning, Category = Lang.Pick("Memory", "Memória"), Title = Lang.Pick("RAM almost full", "Memória RAM quase esgotada"),
                Explanation = Lang.Pick($"{mem30:0}% of the physical RAM is in use. With little free memory, Windows starts using the paging file (disk), which causes noticeable slowness.", $"{mem30:0}% da RAM física está em uso. Com pouca memória livre o Windows passa a usar o arquivo de paginação (disco), o que causa lentidão perceptível."),
                Evidence = top.Select(p => Lang.Pick($"{P(p)}: {Fmt.Bytes(p.Private)} private", $"{P(p)}: {Fmt.Bytes(p.Private)} privados")).Prepend(Lang.Pick($"Available: {Fmt.Bytes(s.MemAvail)} of {Fmt.Bytes(s.MemTotal)}", $"Disponível: {Fmt.Bytes(s.MemAvail)} de {Fmt.Bytes(s.MemTotal)}")).ToList(),
                Suggestions = new() { Lang.Pick("Close apps or tabs you are not using.", "Feche aplicativos ou abas que você não está usando."), Lang.Pick("Restart apps that have been piling up memory for a long time (see the leak alerts).", "Reinicie apps que acumulam memória há muito tempo (veja alertas de vazamento)."), Lang.Pick("Consider adding RAM if this happens often.", "Considere ampliar a RAM se isso for rotina.") }
            }, 5));
        }
        if (s.CommitLimit > 0 && s.CommitPercent >= 90)
            c.Add((new Finding
            {
                Key = "sat-commit", Severity = s.CommitPercent >= 97 ? Severity.Critical : Severity.Warning, Category = Lang.Pick("Memory", "Memória"), Title = Lang.Pick("Committed memory near the limit", "Memória comprometida perto do limite"),
                Explanation = Lang.Pick("The total memory promised to programs is close to the limit (RAM + paging file). If it reaches 100%, programs may fail to allocate memory.", "O total de memória prometida aos programas se aproxima do limite (RAM + arquivo de paginação). Se chegar a 100%, programas podem falhar ao alocar memória."),
                Evidence = new() { Lang.Pick($"Committed: {Fmt.Bytes(s.CommitUsed)} / {Fmt.Bytes(s.CommitLimit)} ({s.CommitPercent:0}%)", $"Comprometida: {Fmt.Bytes(s.CommitUsed)} / {Fmt.Bytes(s.CommitLimit)} ({s.CommitPercent:0}%)") },
                Suggestions = new() { Lang.Pick("Check that the paging file is managed automatically.", "Verifique se o arquivo de paginação está em gerenciamento automático."), Lang.Pick("Close apps that reserve a lot of memory.", "Feche aplicativos que reservam muita memória.") }
            }, 10));

        foreach (var p in procs)
        {
            bool isFg = p.Pid == fg;
            bool heavy = IsHeavyByDesign(p.Name);
            Notes.TryGetValue(p.Name, out var note);

            // ---- CPU por processo ----
            double pc = AvgTail(p.State.CpuHist, n30);
            if (pc >= 25)
            {
                bool expected = isFg || heavy || note != null;
                c.Add((new Finding
                {
                    Key = $"cpu:{p.Pid}", Pid = p.Pid, Subject = p.Name, Category = "CPU",
                    Severity = expected ? Severity.Info : (pc >= 50 ? Severity.Critical : Severity.Warning),
                    Title = expected ? Lang.Pick($"{p.Name}: high CPU use (probably expected)", $"{p.Name}: uso alto de CPU (provavelmente esperado)") : Lang.Pick($"{p.Name} is using a lot of CPU", $"{p.Name} consumindo muita CPU"),
                    Explanation = Lang.Pick($"{p.Name} used on average {pc:0}% of the total CPU capacity over the last 30 s.", $"{p.Name} usou em média {pc:0}% da capacidade total da CPU nos últimos 30 s.") +
                                  (isFg ? Lang.Pick(" It is in the foreground, and high use is normal while you work in it.", " Está em primeiro plano — uso alto é normal enquanto você trabalha nele.") : "") +
                                  (note != null ? " " + note : "") +
                                  (heavy && !isFg ? Lang.Pick(" This kind of app (rendering, AI, encoding) usually uses a lot of CPU by nature.", " Este tipo de aplicativo (render, IA, codificação) costuma usar muita CPU por natureza.") : "") +
                                  Lang.Pick(" High use alone does not mean a fault or malicious software.", " Alto consumo, sozinho, não indica defeito nem software malicioso."),
                    Evidence = new() { Lang.Pick($"30 s average CPU: {pc:0.0}%", $"CPU média 30 s: {pc:0.0}%"), $"Threads: {p.Threads}", Lang.Pick($"Running for {Fmt.Duration(i.Now - p.StartTime)}", $"Em execução há {Fmt.Duration(i.Now - p.StartTime)}"), p.Details.Path ?? Lang.Pick("Path unavailable", "Caminho indisponível") },
                    Suggestions = expected
                        ? new() { Lang.Pick("No action needed if you started this task on purpose.", "Nenhuma ação necessária se a tarefa é intencional."), Lang.Pick("To free up CPU for other tasks, lower the priority of the process.", "Para liberar CPU para outras tarefas, reduza a prioridade do processo.") }
                        : new() { Lang.Pick("Check whether the app is frozen (not responding) and restart it.", "Verifique se o aplicativo está travado (sem resposta) e reinicie-o."), Lang.Pick("Lower the priority (Below normal) instead of ending it.", "Reduza a prioridade (Abaixo do normal) em vez de finalizar."), Lang.Pick("Update the app/drivers; look for extensions or plugins that cause trouble.", "Atualize o aplicativo/drivers; procure extensões ou plugins problemáticos.") },
                    LikelyExpected = expected
                }, 5));
            }
            else if (!isFg && AvgTail(p.State.CpuHist, n60) >= 5 && !heavy && note == null && p.Pid > 4)
            {
                double bg = AvgTail(p.State.CpuHist, n60);
                c.Add((new Finding
                {
                    Key = $"bg:{p.Pid}", Pid = p.Pid, Subject = p.Name, Category = Lang.Pick("Background", "Segundo plano"), Severity = Severity.Info,
                    Title = Lang.Pick($"{p.Name} uses CPU in the background", $"{p.Name} usa CPU em segundo plano"),
                    Explanation = Lang.Pick($"{p.Name} is not in the foreground but kept {bg:0.0}% of the CPU for 1 minute. Many programs sync, index or update in the background; it is only a problem if it goes on for no reason.", $"{p.Name} não está em primeiro plano mas manteve {bg:0.0}% da CPU por 1 minuto. Muitos programas sincronizam, indexam ou atualizam em segundo plano; só é problema se persistir sem motivo."),
                    Evidence = new() { Lang.Pick($"60 s average CPU: {bg:0.0}%", $"CPU média 60 s: {bg:0.0}%"), p.Details.Path ?? Lang.Pick("Path unavailable", "Caminho indisponível") },
                    Suggestions = new() { Lang.Pick("If you do not need the app now, close it completely (including from the tray).", "Se não precisa do aplicativo agora, feche-o completamente (inclusive da bandeja)."), Lang.Pick("Turn it off at startup, if you do not need it there.", "Desative-o da inicialização, se não for necessário.") }
                }, 20));
            }

            // ---- RAM por processo ----
            long limit = Math.Max(2L << 30, s.MemTotal / 7);
            if (p.Private >= limit)
            {
                bool expected = isFg || heavy || note != null;
                c.Add((new Finding
                {
                    Key = $"mem:{p.Pid}", Pid = p.Pid, Subject = p.Name, Category = Lang.Pick("Memory", "Memória"), Severity = expected ? Severity.Info : Severity.Warning,
                    Title = Lang.Pick($"{p.Name} uses a lot of RAM ({Fmt.Bytes(p.Private)})", $"{p.Name} usa muita RAM ({Fmt.Bytes(p.Private)})"),
                    Explanation = Lang.Pick($"{p.Name} holds {Fmt.Bytes(p.Private)} of private memory ({100.0 * p.Private / Math.Max(1, s.MemTotal):0}% of the RAM).", $"{p.Name} mantém {Fmt.Bytes(p.Private)} de memória privada ({100.0 * p.Private / Math.Max(1, s.MemTotal):0}% da RAM).") + (note != null ? " " + note : "") +
                                  Lang.Pick(" Apps may keep large caches on purpose to be faster.", " Aplicativos podem manter caches grandes de propósito para ganhar velocidade."),
                    Evidence = new() { Lang.Pick($"Private memory: {Fmt.Bytes(p.Private)}", $"Memória privada: {Fmt.Bytes(p.Private)}"), Lang.Pick($"Working set: {Fmt.Bytes(p.WorkingSet)}", $"Conjunto de trabalho: {Fmt.Bytes(p.WorkingSet)}"), Lang.Pick($"Committed: {Fmt.Bytes(p.Commit)}", $"Comprometida: {Fmt.Bytes(p.Commit)}") },
                    Suggestions = new() { Lang.Pick("If the system is slow, restart this app to get memory back.", "Se o sistema estiver lento, reinicie este aplicativo para recuperar memória."), Lang.Pick("Close projects/tabs you are not using.", "Feche projetos/abas que não está usando.") },
                    LikelyExpected = expected
                }, 10));
            }

            // ---- vazamento ----
            var leak = p.State.LeakSeries.Count >= 60 ? LeakAnalysis.Analyze(p.State.LeakSeries.ToArray(), 10) : new LeakResult();
            if (leak.Suspected && p.Pid > 4)
                c.Add((new Finding
                {
                    Key = $"leak:{p.Pid}", Pid = p.Pid, Subject = p.Name, Category = Lang.Pick("Leak", "Vazamento"), Severity = Severity.Warning,
                    Title = Lang.Pick($"{p.Name}: possible memory leak", $"{p.Name}: possível vazamento de memória"),
                    Explanation = Lang.Pick($"The private memory of {p.Name} grew continuously for {leak.WindowMinutes:0} min, without relevant releases (linear fit R²={leak.R2:0.00}). This is a sign, not proof: some apps grow while they load data or fill caches.", $"A memória privada de {p.Name} cresceu de forma contínua por {leak.WindowMinutes:0} min, sem liberações relevantes (ajuste linear R²={leak.R2:0.00}). Isso é um indício, não prova: alguns apps crescem enquanto carregam dados ou enchem caches."),
                    Evidence = new() { Lang.Pick($"Growth: +{Fmt.Bytes(leak.GrowthBytes)} in {leak.WindowMinutes:0} min", $"Crescimento: +{Fmt.Bytes(leak.GrowthBytes)} em {leak.WindowMinutes:0} min"), Lang.Pick($"Rate: {Fmt.Bytes(leak.SlopeBytesPerMin)}/min", $"Taxa: {Fmt.Bytes(leak.SlopeBytesPerMin)}/min"), Lang.Pick($"Memory now: {Fmt.Bytes(p.Private)}", $"Memória atual: {Fmt.Bytes(p.Private)}") },
                    Suggestions = new() { Lang.Pick("Save your work and restart the app to release the memory.", "Salve seu trabalho e reinicie o aplicativo para liberar a memória."), Lang.Pick("Check for an update of the app, plugin or driver.", "Verifique se há atualização do aplicativo, plugin ou driver."), Lang.Pick("If it grows fast again after a restart, report it to the vendor.", "Se o crescimento voltar rápido após reiniciar, reporte ao fornecedor.") }
                }, 0));

            // ---- VRAM por processo ----
            if (s.Gpu.VramTotal is > 0 && p.VramDedicated >= s.Gpu.VramTotal * 0.5)
            {
                bool expected = isFg || heavy;
                c.Add((new Finding
                {
                    Key = $"vram:{p.Pid}", Pid = p.Pid, Subject = p.Name, Category = "VRAM", Severity = expected ? Severity.Info : Severity.Warning,
                    Title = Lang.Pick($"{p.Name} takes up {100.0 * p.VramDedicated / s.Gpu.VramTotal.Value:0}% of the VRAM", $"{p.Name} ocupa {100.0 * p.VramDedicated / s.Gpu.VramTotal.Value:0}% da VRAM"),
                    Explanation = Lang.Pick($"{p.Name} uses {Fmt.Bytes(p.VramDedicated)} of the dedicated VRAM. Games, renders and AI models reserve VRAM on purpose; it is only a problem when the VRAM runs out and data moves to RAM, which lowers performance.", $"{p.Name} usa {Fmt.Bytes(p.VramDedicated)} da VRAM dedicada. Jogos, renders e modelos de IA reservam VRAM de propósito; o problema ocorre apenas quando a VRAM acaba e dados passam para a RAM, reduzindo o desempenho."),
                    Evidence = new() { Lang.Pick($"Process VRAM: {Fmt.Bytes(p.VramDedicated)}", $"VRAM do processo: {Fmt.Bytes(p.VramDedicated)}"), Lang.Pick($"Total VRAM: {Fmt.Bytes(s.Gpu.VramTotal.Value)}", $"VRAM total: {Fmt.Bytes(s.Gpu.VramTotal.Value)}") },
                    Suggestions = new() { Lang.Pick("Lower the textures/resolution or the model/batch size.", "Reduza texturas/resolução ou o tamanho do modelo/lote."), Lang.Pick("Close other apps that use the GPU.", "Feche outros aplicativos que usam a GPU.") },
                    LikelyExpected = expected
                }, 10));
            }

            // ---- Disco por processo ----
            double io = AvgTail(p.State.IoHist, n30);
            if (io >= 30e6)
                c.Add((new Finding
                {
                    Key = $"io:{p.Pid}", Pid = p.Pid, Subject = p.Name, Category = Lang.Pick("Disk", "Disco"), Severity = (isFg || heavy || note != null) ? Severity.Info : Severity.Warning,
                    Title = Lang.Pick($"{p.Name}: heavy I/O activity ({io / 1048576.0:0} MB/s)", $"{p.Name}: atividade intensa de E/S ({io / 1048576.0:0} MB/s)"),
                    Explanation = Lang.Pick($"{p.Name} moved on average {io / 1048576.0:0} MB/s of data (files, devices and pipes) over the last 30 s. Copies, installs, renders and downloads normally cause this.", $"{p.Name} moveu em média {io / 1048576.0:0} MB/s de dados (arquivos, dispositivos e pipes) nos últimos 30 s. Cópias, instalações, renders e downloads causam isso normalmente.") + (note != null ? " " + note : ""),
                    Evidence = new() { Lang.Pick($"30 s average I/O: {io / 1048576.0:0.0} MB/s", $"E/S média 30 s: {io / 1048576.0:0.0} MB/s"), Lang.Pick($"Reading now: {Fmt.Rate(p.IoReadBps)} / Writing: {Fmt.Rate(p.IoWriteBps)}", $"Leitura atual: {Fmt.Rate(p.IoReadBps)} / Escrita: {Fmt.Rate(p.IoWriteBps)}") },
                    Suggestions = new() { Lang.Pick("Wait for the task to finish if you started it on purpose.", "Aguarde a tarefa terminar se ela for intencional."), Lang.Pick("If not, check what is syncing (OneDrive/antivirus/indexing) and pause it.", "Se não for, verifique sincronização (OneDrive/antivírus/indexação) e pause-a.") },
                    LikelyExpected = isFg || heavy || note != null
                }, 10));

            // ---- Inicialização lenta ----
            if (p.State.StartAfterBootSec is > 0 and <= 300 && p.State.CpuSecondsTotal >= 30 && s.Uptime.TotalHours < 2)
                c.Add((new Finding
                {
                    Key = $"startup:{p.Pid}", Pid = p.Pid, Subject = p.Name, Category = Lang.Pick("Startup", "Inicialização"), Severity = Severity.Info,
                    Title = Lang.Pick($"{p.Name} slowed down startup", $"{p.Name} pesou na inicialização"),
                    Explanation = Lang.Pick($"{p.Name} started {p.State.StartAfterBootSec:0} s after boot and has already used {p.State.CpuSecondsTotal:0} s of CPU. Programs that start with Windows compete for CPU/disk just when you want to start using the PC.", $"{p.Name} iniciou {p.State.StartAfterBootSec:0} s após o boot e já consumiu {p.State.CpuSecondsTotal:0} s de CPU. Programas que iniciam com o Windows competem por CPU/disco justamente quando você quer começar a usar o PC."),
                    Evidence = new() { Lang.Pick($"Started {p.State.StartAfterBootSec:0} s after boot", $"Iniciado {p.State.StartAfterBootSec:0} s após o boot"), Lang.Pick($"CPU used so far: {p.State.CpuSecondsTotal:0} s", $"CPU acumulada: {p.State.CpuSecondsTotal:0} s"), Lang.Pick($"I/O so far: {Fmt.Bytes(p.State.IoBytesTotal)}", $"E/S acumulada: {Fmt.Bytes(p.State.IoBytesTotal)}") },
                    Suggestions = new() { Lang.Pick("In 'Startup Programs', turn it off if you do not need it right after turning on the PC.", "Em 'Inicialização', desative-o se não precisar dele logo ao ligar."), Lang.Pick("Or delay its start (scheduled task with a delay).", "Ou atrase seu início (tarefa agendada com atraso).") }
                }, 0));
        }

        // ---- VRAM global ----
        if (s.Gpu.VramTotal is > 0 && s.Gpu.VramUsed.HasValue)
        {
            double pct = 100.0 * s.Gpu.VramUsed.Value / s.Gpu.VramTotal.Value;
            if (pct >= st.VramWarnPercent)
            {
                var top = procs.OrderByDescending(p => p.VramDedicated).Take(3).Where(p => p.VramDedicated > 0).ToList();
                c.Add((new Finding
                {
                    Key = "sat-vram", Severity = pct >= 97 ? Severity.Critical : Severity.Warning, Category = "VRAM", Title = Lang.Pick("VRAM almost full", "VRAM quase esgotada"),
                    Explanation = Lang.Pick($"{pct:0}% of the VRAM is in use. When it runs out, the driver moves data to RAM (shared memory), which causes FPS drops, stutters and slow AI/renders.", $"{pct:0}% da VRAM está ocupada. Ao esgotar, o driver passa dados para a RAM (memória compartilhada), causando quedas de FPS, engasgos e lentidão em IA/renders."),
                    Evidence = top.Select(p => $"{P(p)}: {Fmt.Bytes(p.VramDedicated)}").Prepend($"{Fmt.Bytes(s.Gpu.VramUsed.Value)} de {Fmt.Bytes(s.Gpu.VramTotal.Value)}").ToList(),
                    Suggestions = new() { Lang.Pick("Close GPU-accelerated apps you are not using (browsers, overlays).", "Feche aplicativos com aceleração de GPU que não está usando (navegadores, overlays)."), Lang.Pick("Lower the textures/quality, the resolution or the model/batch size.", "Reduza texturas/qualidade, resolução ou tamanho do modelo/lote."), Lang.Pick("Quantize the AI model or use partial offload.", "Quantize o modelo de IA ou use offload parcial.") }
                }, 5));
            }
        }

        // ---- GPU ----
        double gpu30 = AvgTail(R.Gpu, n30);
        if (gpu30 >= 95)
        {
            var top = procs.Where(p => p.Gpu > 1).OrderByDescending(p => p.Gpu).Take(3).ToList();
            bool exp = top.Count > 0 && (top[0].Pid == fg || IsHeavyByDesign(top[0].Name));
            c.Add((new Finding
            {
                Key = "sat-gpu", Severity = exp ? Severity.Info : Severity.Warning, Category = "GPU", Title = exp ? Lang.Pick("GPU at full use (expected)", "GPU em uso máximo (esperado)") : Lang.Pick("GPU saturated", "GPU saturada"),
                Explanation = Lang.Pick($"The GPU averaged {gpu30:0}% for 30 s. In games, renders and AI inference, 95–100% means the GPU is being used well. It is not a fault.", $"A GPU ficou em média {gpu30:0}% por 30 s. Em jogos, renders e inferência de IA, 95–100% significa que a GPU está sendo bem aproveitada — não é defeito.") + (exp ? "" : Lang.Pick(" If you are not running anything heavy, look into the consumer listed.", " Se você não está executando algo pesado, investigue o consumidor listado.")),
                Evidence = top.Select(p => $"{P(p)}: {p.Gpu:0}% ({p.GpuEngines})").Prepend(Lang.Pick($"30 s average: {gpu30:0}%", $"Média 30 s: {gpu30:0}%")).ToList(),
                Suggestions = new() { Lang.Pick("Limit the FPS (V-Sync/limiter) to lower load and heat.", "Limite o FPS (V-Sync/limitador) para reduzir carga e calor."), Lang.Pick("Close apps that use the GPU in the background.", "Feche aplicativos que usam GPU em segundo plano.") }, LikelyExpected = exp
            }, 10));
        }
        if (s.Gpu.Temperature is double gt && gt >= st.GpuTempWarn)
            c.Add((new Finding
            {
                Key = "temp-gpu", Severity = gt >= st.GpuTempWarn + 5 ? Severity.Critical : Severity.Warning, Category = Lang.Pick("Temperature", "Temperatura"), Title = Lang.Pick($"GPU hot ({gt:0} °C)", $"GPU quente ({gt:0} °C)"),
                Explanation = Lang.Pick("The GPU temperature is high. Under steady load it commonly reaches 70–80 °C; above that the driver lowers the clocks (throttling) and performance drops.", "A temperatura da GPU está elevada. Em carga contínua é comum chegar a 70–80 °C; acima disso o driver reduz clocks (throttling) e o desempenho cai."),
                Evidence = new() { Lang.Pick($"Temperature: {gt:0} °C", $"Temperatura: {gt:0} °C"), Lang.Pick($"Fan: {(s.Gpu.FanPercent.HasValue ? s.Gpu.FanPercent.Value.ToString("0") + "%" : "unavailable")}", $"Ventoinha: {(s.Gpu.FanPercent.HasValue ? s.Gpu.FanPercent.Value.ToString("0") + "%" : "indisponível")}"), Lang.Pick($"Throttling reasons: {s.Gpu.ThrottleReasons ?? "unavailable"}", $"Motivos de throttling: {s.Gpu.ThrottleReasons ?? "indisponível"}") },
                Suggestions = new() { Lang.Pick("Improve the airflow of the case and clean the filters/fans.", "Melhore o fluxo de ar do gabinete e limpe filtros/ventoinhas."), Lang.Pick("Adjust the fan curve or apply an undervolt.", "Ajuste a curva de ventoinha ou aplique undervolt."), Lang.Pick("Limit FPS/power.", "Limite FPS/potência.") }
            }, 10));
        if (s.CpuTempC is double ct && ct >= st.CpuTempWarn)
            c.Add((new Finding
            {
                Key = "temp-cpu", Severity = Severity.Warning, Category = Lang.Pick("Temperature", "Temperatura"),
                Title = s.CpuTempIsDeep ? Lang.Pick($"CPU hot ({ct:0} °C)", $"CPU quente ({ct:0} °C)") : Lang.Pick($"High ACPI thermal zone ({ct:0} °C)", $"Zona térmica ACPI elevada ({ct:0} °C)"),
                Explanation = s.CpuTempIsDeep
                    ? Lang.Pick("The CPU temperature, read straight from the processor's sensor, is high. Near the thermal limit the CPU lowers its clock (throttling) and performance drops.", "A temperatura da CPU, lida direto do sensor do processador, está alta. Perto do limite térmico a CPU reduz o clock (throttling) e o desempenho cai.")
                    : Lang.Pick("The ACPI thermal zone reported by Windows is high. Note: this sensor is not necessarily the temperature of the CPU cores; use a dedicated sensor tool to confirm.", "A zona térmica ACPI reportada pelo Windows está alta. Atenção: este sensor não é necessariamente a temperatura dos núcleos da CPU; use uma ferramenta de sensores dedicada para confirmar."),
                Evidence = new() { s.CpuTempIsDeep ? Lang.Pick($"CPU temperature: {ct:0} °C", $"Temperatura da CPU: {ct:0} °C") : Lang.Pick($"Thermal zone: {ct:0} °C", $"Zona térmica: {ct:0} °C") }, Suggestions = new() { Lang.Pick("Check the cooler, thermal paste and airflow.", "Verifique cooler, pasta térmica e fluxo de ar.") }
            }, 10));

        // ---- Disco ----
        double busy = AvgTail(R.DiskBusy, n30);
        double lat = AvgTail(R.DiskLatency, n30);
        if (busy >= 90 || (lat >= 50 && s.DiskQueue >= 2))
        {
            var top = procs.OrderByDescending(p => p.IoTotalBps).Take(3).Where(p => p.IoTotalBps > 1e5).ToList();
            c.Add((new Finding
            {
                Key = "sat-disk", Severity = Severity.Warning, Category = Lang.Pick("Disk", "Disco"), Title = Lang.Pick("Storage saturated", "Armazenamento saturado"),
                Explanation = Lang.Pick($"The disk was busy {busy:0}% of the time (average latency {lat:0} ms). When the disk is saturated, opening programs and files gets slow, even with the CPU free.", $"O disco ficou ocupado {busy:0}% do tempo (latência média {lat:0} ms). Quando o disco satura, abrir programas e arquivos fica lento, mesmo com CPU livre."),
                Evidence = top.Select(p => $"{P(p)}: {Fmt.Rate(p.IoTotalBps)}").Prepend(Lang.Pick($"Queue: {s.DiskQueue:0.0} · Read {Fmt.Rate(s.DiskReadBps)} · Write {Fmt.Rate(s.DiskWriteBps)}", $"Fila: {s.DiskQueue:0.0} · Leitura {Fmt.Rate(s.DiskReadBps)} · Escrita {Fmt.Rate(s.DiskWriteBps)}")).ToList(),
                Suggestions = new() { Lang.Pick("Wait for copies/updates/scans in progress to finish.", "Aguarde a conclusão de cópias/atualizações/varreduras em andamento."), Lang.Pick("Check the health of the disk (SMART) if it is often slow.", "Verifique a saúde do disco (SMART) se a lentidão for frequente."), Lang.Pick("Keep at least 15% of free space on SSDs.", "Mantenha pelo menos 15% de espaço livre em SSDs.") }
            }, 10));
        }

        // ---- Rede ----
        if (s.NetCapacityBps > 0)
        {
            double pct = 100.0 * (AvgTail(R.NetDown, n15) + AvgTail(R.NetUp, n15)) / s.NetCapacityBps;
            if (pct >= 90)
                c.Add((new Finding
                {
                    Key = "sat-net", Severity = Severity.Warning, Category = Lang.Pick("Network", "Rede"), Title = Lang.Pick("Network link saturated", "Link de rede saturado"),
                    Explanation = Lang.Pick($"Traffic is at ~{pct:0}% of the link capacity ({Fmt.Mbps(s.NetCapacityBps)}). Downloads, backups and streaming may be competing for bandwidth. Usage per process needs ETW (administrator) and is not measured in this version.", $"O tráfego está em ~{pct:0}% da capacidade do link ({Fmt.Mbps(s.NetCapacityBps)}). Downloads, backups e streaming podem estar competindo por banda. O consumo por processo requer ETW (administrador) e não é medido nesta versão."),
                    Evidence = new() { $"Download: {Fmt.Mbps(s.NetDownBps)} · Upload: {Fmt.Mbps(s.NetUpBps)}" },
                    Suggestions = new() { Lang.Pick("Pause downloads/syncs that are not urgent.", "Pause downloads/sincronizações que não são urgentes."), Lang.Pick("Check for automatic updates in progress.", "Verifique atualizações automáticas em andamento.") }
                }, 5));
        }
    }
}
