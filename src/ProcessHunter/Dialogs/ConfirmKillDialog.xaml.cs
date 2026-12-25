using System.Windows;
using ProcessHunter.Core;

namespace ProcessHunter.Dialogs;

public partial class ConfirmKillDialog : Window
{
    public bool Confirmed { get; private set; }

    public ConfirmKillDialog(string processName, int pid, bool isTree)
    {
        InitializeComponent();
        TxtProcName.Text = isTree ? Lang.Pick($"Process Tree: {processName}", $"Árvore de Processos: {processName}") : Lang.Pick($"Process: {processName}", $"Processo: {processName}");
        TxtPid.Text = Lang.Pick($"PID: {pid} · End child processes: {(isTree ? "Yes (whole tree)" : "No")}", $"PID: {pid} · Encerrar dependentes: {(isTree ? "Sim (Árvore completa)" : "Não")}");
        if (isTree)
        {
            TxtSub.Text = Lang.Pick("All of its child processes will be ended too.", "Todos os processos filhos associados também serão finalizados.");
        }
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        Confirmed = false;
        DialogResult = false;
        Close();
    }

    private void BtnConfirm_Click(object sender, RoutedEventArgs e)
    {
        Confirmed = true;
        DialogResult = true;
        Close();
    }
}
