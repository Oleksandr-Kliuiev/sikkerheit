#Requires -Version 5.1
function Remove-OwnedRdpFirstLogonArtifacts {
    $owned=Get-Content ($script:LabRoot+'\account-owned.json') -Raw|ConvertFrom-Json
    $before=Get-Content ($script:LabRoot+'\before.json') -Raw|ConvertFrom-Json
    if($owned.name -cne ('SkLab_'+$script:Profile.identifier.Substring(0,12)) -or $owned.sid -ceq $script:Profile.operatorSid){throw 'Owned fresh SID required'}
    $removedRules=@();$removedTasks=@()
    foreach($rule in @(Get-NetFirewallRule|Where-Object {$_.Owner -ceq $owned.sid})){
        if(@($before.firewallRules|Where-Object {$_.name -ceq $rule.Name}).Count -or $rule.PolicyStoreSourceType.ToString() -cne 'Local'){throw 'Preexisting or nonlocal rule refused'}
        $removedRules+=@{name=$rule.Name;owner=$rule.Owner}
        Remove-NetFirewallRule -InputObject $rule
    }
    $name='OneDrive Reporting Task-'+$owned.sid
    $task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
    if($task){
        if($task.Principal.UserId -cne $owned.sid -or @($before.tasks|Where-Object {$_.name -ceq $name -and $_.path -ceq '\'}).Count){throw 'Foreign OneDrive task refused'}
        $removedTasks+=@{name=$name;principal=$task.Principal.UserId;definition=(Export-ScheduledTask -TaskName $name -TaskPath '\')}
        Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
    }
    Write-VpsJson 'first-logon-artifacts-cleaned' @{passed=$true;sid=$owned.sid;firewallRules=$removedRules;tasks=$removedTasks}
}
