# Optional, unelevated user interface. No launch from the installer or service.
function Add-AgentTray {
    param([string]$FileId, [string]$ComponentId)
    Add-MsiRow Directory @('Directory','Directory_Parent','DefaultDir') @('ProgramMenuFolder','TARGETDIR','.')
    Add-MsiRow Component @('Component','ComponentId','Directory_','Attributes','KeyPath') @('StatusDirectory','{DA918021-34A2-4328-867D-6DF6860562A3}','INSTALLFOLDER',260,'StatusPath')
    Add-MsiRow FeatureComponents @('Feature_','Component_') @('Main','StatusDirectory')
    Add-MsiRow Registry @('Registry','Root','Key','Name','Value','Component_') @('StatusPath',2,'SOFTWARE\Sikkerheit\Agent','PublicStatusEnabled','#1','StatusDirectory')
    Add-MsiRow Registry @('Registry','Root','Key','Name','Value','Component_') @('TrayStartup',2,'SOFTWARE\Microsoft\Windows\CurrentVersion\Run','Sikkerheit',('"[#'+$FileId+']" --background'),$ComponentId)
    Add-MsiRow Shortcut @('Shortcut','Directory_','Name','Component_','Target','Description','ShowCmd') @('TrayStartMenu','ProgramMenuFolder','Sikkerheit',$ComponentId,('[#'+$FileId+']'),'Sikkerheit',1)
    Add-MsiSequence RemoveShortcuts 3200 'REMOVE~="ALL"'
    Add-MsiSequence CreateShortcuts 4500 'NOT REMOVE~="ALL"'
}
