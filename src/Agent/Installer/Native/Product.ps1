function Add-AgentProduct {
    $upgrade='{6F1C2A52-8C0E-4D57-9A43-5B8E0F7D1C26}'
    $properties=[ordered]@{
        ProductCode=(Get-StableMsiGuid "$Architecture|$Version|$Manufacturer|$ServerUrl")
        UpgradeCode=$upgrade;ProductName='Sikkerheit Agent';ProductVersion=$Version;Manufacturer=$Manufacturer
        ProductLanguage='1033';ALLUSERS='1';INSTALLLEVEL='1';REINSTALLMODE='amus'
        SecureCustomProperties='PROXY;OLDPRODUCTS;NATIVEARCH;NATIVEWINDOWSBUILD';MsiHiddenProperties='PROXY'
        ProxyQuote='"';ProxyBackslash='\';ARPNOMODIFY='1';ARPNOREPAIR='1'
    }
    foreach($key in $properties.Keys){Add-MsiProperty $key $properties[$key]}
    foreach($row in @(@('TARGETDIR',$null,'SourceDir'),@('System64Folder','TARGETDIR','.'),@('ProgramFiles64Folder','TARGETDIR','.'),@('SIKKERHEITDIR','ProgramFiles64Folder','Sikkerheit'),@('INSTALLFOLDER','SIKKERHEITDIR','Agent'),@('CommonAppDataFolder','TARGETDIR','.'),@('DATAPARENT','CommonAppDataFolder','Sikkerheit'),@('DATADIR','DATAPARENT','Agent'))){Add-MsiRow Directory @('Directory','Directory_Parent','DefaultDir') $row}
    Add-MsiRow Feature @('Feature','Title','Level','Attributes') @('Main','Sikkerheit Agent',1,0)
    foreach($item in @(@('NATIVEARCH','NativeArchitecture','SYSTEM\CurrentControlSet\Control\Session Manager\Environment','PROCESSOR_ARCHITECTURE'),@('NATIVEWINDOWSBUILD','NativeWindowsBuild','SOFTWARE\Microsoft\Windows NT\CurrentVersion','CurrentBuildNumber'))){
        Add-MsiRow AppSearch @('Property','Signature_') @($item[0],$item[1])
        Add-MsiRow RegLocator @('Signature_','Root','Key','Name','Type') @($item[1],2,$item[2],$item[3],18)
    }
    $native=if($Architecture -eq 'arm64'){'ARM64'}else{'AMD64'}
    $minimum=if($Architecture -eq 'arm64'){22000}else{17763}
    foreach($condition in @('MsiNTProductType = 1','VersionNT64',("NATIVEARCH = `"$native`""),("NATIVEWINDOWSBUILD >= $minimum"),'NOT PROXY OR (NOT (PROXY >< ProxyQuote) AND NOT (PROXY >< ProxyBackslash) AND NOT (PROXY >< "@"))')){
        Add-MsiRow LaunchCondition @('Condition','Description') @($condition,'Use a supported native Windows client and a proxy without credentials, quotes or backslashes.')
    }
    # Include all versions, including higher versions for explicitly approved RMM downgrades.
    Add-MsiRow Upgrade @('UpgradeCode','Attributes','ActionProperty') @($upgrade,1,'OLDPRODUCTS')
    Add-MsiRow Component @('Component','ComponentId','Directory_','Attributes','KeyPath') @('DataDirectory','{5A0D9C4B-7E31-4B82-A6F9-0C2E8D1B3F57}','DATADIR',260,'DataPath')
    Add-MsiRow FeatureComponents @('Feature_','Component_') @('Main','DataDirectory')
    Add-MsiRow Registry @('Registry','Root','Key','Name','Value','Component_') @('DataPath',2,'SOFTWARE\Sikkerheit\Agent','DataDirectory','[DATADIR]','DataDirectory')
    Add-MsiRow CreateFolder @('Directory_','Component_') @('DATADIR','DataDirectory')
    Add-MsiRow MsiLockPermissionsEx @('MsiLockPermissionsEx','LockObject','Table','SDDLText') @('DataSystemOnly','DATADIR','CreateFolder','O:SYG:SYD:P(A;OICI;FA;;;SY)')
    Add-MsiRow ServiceInstall @('ServiceInstall','Name','DisplayName','ServiceType','StartType','ErrorControl','Arguments','Component_','Description') @('AgentServiceInstall','Sikkerheit.Agent','Sikkerheit Agent',16,2,32769,('"--Agent:ServerUrl='+$ServerUrl+'" "--Agent:Proxy=[PROXY]"'),'AgentService','Security posture collector')
    Add-MsiRow ServiceControl @('ServiceControl','Name','Event','Wait','Component_') @('AgentServiceControl','Sikkerheit.Agent',163,1,'AgentService')
    Add-MsiRow CustomAction @('Action','Type','Source','Target') @('ConfigureRecovery',3090,'AgentExe','--installer-configure-recovery')
    Add-MsiRow CustomAction @('Action','Type','Source','Target') @('RemoveAgentData',3090,'AgentExe','--installer-remove-data')
    $actions=[ordered]@{FindRelatedProducts=25;AppSearch=50;LaunchConditions=100;ValidateProductID=700;CostInitialize=800;FileCost=900;CostFinalize=1000;MigrateFeatureStates=1200;InstallValidate=1400;InstallInitialize=1500;RemoveExistingProducts=1501;ProcessComponents=1600;UnpublishFeatures=1800;StopServices=1900;DeleteServices=2000;RemoveRegistryValues=2600;RemoveFiles=3500;RemoveFolders=3600;CreateFolders=3700;InstallFiles=4000;WriteRegistryValues=5000;InstallServices=5800;StartServices=5900;RegisterUser=6000;RegisterProduct=6100;PublishFeatures=6300;PublishProduct=6400;InstallFinalize=6600}
    foreach($action in $actions.Keys){Add-MsiSequence $action $actions[$action] $null}
    # The old product queues these during its upgrade-uninstall, before service deletion.
    # Rollback recreates the service first, then fixed Windows sc.exe commands restore its recovery policy.
    Add-MsiRow CustomAction @('Action','Type','Source','Target') @('RollbackRecovery',3362,'System64Folder','"[System64Folder]sc.exe" failure Sikkerheit.Agent reset= 86400 actions= restart/60000/restart/60000/restart/60000')
    Add-MsiRow CustomAction @('Action','Type','Source','Target') @('RollbackRecoveryFlag',3362,'System64Folder','"[System64Folder]sc.exe" failureflag Sikkerheit.Agent 1')
    Add-MsiSequence RollbackRecoveryFlag 1851 'REMOVE="ALL" AND UPGRADINGPRODUCTCODE'
    Add-MsiSequence RollbackRecovery 1852 'REMOVE="ALL" AND UPGRADINGPRODUCTCODE'
    Add-MsiSequence ConfigureRecovery 5850 'NOT REMOVE~="ALL"'
    Add-MsiSequence RemoveAgentData 1950 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'
    foreach($action in @('FindRelatedProducts','AppSearch','LaunchConditions','CostInitialize','FileCost','CostFinalize','MigrateFeatureStates')){
        Add-MsiRow InstallUISequence @('Action','Sequence') @($action,[int]$actions[$action])
    }
    Add-MsiRow InstallUISequence @('Action','Sequence') @('ExecuteAction',1300)
}
