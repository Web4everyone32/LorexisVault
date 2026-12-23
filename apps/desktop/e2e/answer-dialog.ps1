# Answers a native file dialog: puts a path into its file name box and presses
# its button through window messages. Simulated typing loses keys on busy
# machines. Keep this file ASCII, because Windows PowerShell 5.1 runs it.
param([Parameter(Mandatory = $true)][string]$Title, [Parameter(Mandatory = $true)][string]$Path)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class Dialog {
    delegate bool Visit(IntPtr window, IntPtr state);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string kind, string title);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Visit visit, IntPtr state);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int size);
    [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr window);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeout(
        IntPtr window, uint message, IntPtr size, string text, uint flags, uint wait, out IntPtr result);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeout(
        IntPtr window, uint message, IntPtr size, StringBuilder text, uint flags, uint wait, out IntPtr result);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr first, IntPtr second);

    // 1148 is the file name box when opening and 1001 when saving.
    public static IntPtr NameBox(IntPtr dialog) {
        IntPtr found = IntPtr.Zero;
        EnumChildWindows(dialog, delegate (IntPtr child, IntPtr state) {
            var name = new StringBuilder(64);
            GetClassName(child, name, name.Capacity);
            int id = GetDlgCtrlID(child);
            if (name.ToString() == "Edit" && (id == 1148 || id == 1001) && IsWindowVisible(child)) found = child;
            return found == IntPtr.Zero;
        }, IntPtr.Zero);
        return found;
    }
    public static string Read(IntPtr box) {
        IntPtr result;
        var now = new StringBuilder(1024);
        SendMessageTimeout(box, 0x000D, new IntPtr(now.Capacity), now, 2, 5000, out result);
        return now.ToString();
    }
    public static void Fill(IntPtr box, string text) {
        IntPtr result;
        SendMessageTimeout(box, 0x000C, IntPtr.Zero, text, 2, 5000, out result);
        // EN_CHANGE, as typing would send it.
        PostMessage(GetParent(box), 0x0111, new IntPtr((0x0300 << 16) | GetDlgCtrlID(box)), box);
    }
    [DllImport("user32.dll")] static extern IntPtr GetParent(IntPtr window);
}
'@
$clock = [Diagnostics.Stopwatch]::StartNew()
$answered = $false
$steady = 0
while ($clock.Elapsed.TotalSeconds -lt 45) {
    $dialog = [Dialog]::FindWindow('#32770', $Title)
    if ($dialog -eq [IntPtr]::Zero) {
        if ($answered) { exit 0 }
    } elseif ([Dialog]::IsWindowVisible($dialog)) {
        $box = [Dialog]::NameBox($dialog)
        if ($box -ne [IntPtr]::Zero) {
            # On its first use the dialog can put its own name back late, so
            # answer only after the path has stayed for two seconds.
            $now = [Dialog]::Read($box)
            Write-Output "$($clock.ElapsedMilliseconds) ms: '$now'"
            if ($now -cne $Path) {
                $steady = 0
                [Dialog]::Fill($box, $Path)
            } elseif (++$steady -ge 5) {
                # WM_COMMAND with IDOK.
                $answered = [Dialog]::PostMessage($dialog, 0x0111, [IntPtr]1, [IntPtr]::Zero)
                $steady = 0
            }
        }
    }
    Start-Sleep -Milliseconds 400
}
Write-Error "not answered (pressed: $answered)"
exit 4
