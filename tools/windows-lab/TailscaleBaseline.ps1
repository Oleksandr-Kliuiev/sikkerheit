#Requires -Version 5.1
function Get-TailscaleLabBaseline {
    $services=@(Get-CimInstance Win32_Service|Sort-Object Name|Select-Object Name,StartMode,StartName,PathName)
    $tasks=@(Get-ScheduledTask|Where-Object {$_.TaskName -notlike 'Sikkerheit-Tailscale-Lab-*'}|Sort-Object TaskPath,TaskName|ForEach-Object {
        [ordered]@{path=$_.TaskPath;name=$_.TaskName;definition=(Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath)}
    })
    $certificates=@(Get-ChildItem Cert:\LocalMachine\Root,Cert:\LocalMachine\CA|Sort-Object PSParentPath,Thumbprint|Select-Object PSParentPath,Thumbprint)
    $firewall=@(Get-NetFirewallProfile|Sort-Object Name|Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction)
    $agent=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"|Select-Object Name,State,StartMode,StartName,PathName,ProcessId
    $os=Get-CimInstance Win32_OperatingSystem
    [ordered]@{services=$services;tasks=$tasks;certificates=$certificates;firewall=$firewall;
        winHttpProxy=(@(& netsh winhttp show proxy)-join "`n");agent=@($agent);
        boot=$os.LastBootUpTime.ToUniversalTime().ToString('o')}
}
