# MSI 5 standard table schemas. Custom behavior is limited to two fixed SYSTEM actions in the installed agent.
function Initialize-MsiTables {
    $schemas=@(
        @('Property','`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL','Property'),
        @('Directory','`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL','Directory'),
        @('Feature','`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL','Feature'),
        @('Component','`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72)','Component'),
        @('FeatureComponents','`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL','Feature_`,`Component_'),
        @('File','`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL','File'),
        @('MsiFileHash','`File_` CHAR(72) NOT NULL, `Options` SHORT NOT NULL, `HashPart1` LONG NOT NULL, `HashPart2` LONG NOT NULL, `HashPart3` LONG NOT NULL, `HashPart4` LONG NOT NULL','File_'),
        @('Media','`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72)','DiskId'),
        @('Registry','`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Value` CHAR(0), `Component_` CHAR(72) NOT NULL','Registry'),
        @('CreateFolder','`Directory_` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL','Directory_`,`Component_'),
        @('Shortcut','`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72), `Arguments` CHAR(255), `Description` CHAR(255), `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72), `DisplayResourceDLL` CHAR(255), `DisplayResourceId` LONG, `DescriptionResourceDLL` CHAR(255), `DescriptionResourceId` LONG','Shortcut'),
        @('MsiLockPermissionsEx','`MsiLockPermissionsEx` CHAR(72) NOT NULL, `LockObject` CHAR(72) NOT NULL, `Table` CHAR(32) NOT NULL, `SDDLText` CHAR(0) NOT NULL, `Condition` CHAR(255)','MsiLockPermissionsEx'),
        @('ServiceInstall','`ServiceInstall` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `DisplayName` CHAR(255), `ServiceType` LONG NOT NULL, `StartType` LONG NOT NULL, `ErrorControl` LONG NOT NULL, `LoadOrderGroup` CHAR(255), `Dependencies` CHAR(255), `StartName` CHAR(255), `Password` CHAR(255), `Arguments` CHAR(255), `Component_` CHAR(72) NOT NULL, `Description` CHAR(255)','ServiceInstall'),
        @('ServiceControl','`ServiceControl` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Event` SHORT NOT NULL, `Arguments` CHAR(255), `Wait` SHORT, `Component_` CHAR(72) NOT NULL','ServiceControl'),
        @('Signature','`Signature` CHAR(72) NOT NULL, `FileName` CHAR(255), `MinVersion` CHAR(20), `MaxVersion` CHAR(20), `MinSize` LONG, `MaxSize` LONG, `MinDate` LONG, `MaxDate` LONG, `Languages` CHAR(255)','Signature'),
        @('AppSearch','`Property` CHAR(72) NOT NULL, `Signature_` CHAR(72) NOT NULL','Property`,`Signature_'),
        @('RegLocator','`Signature_` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Type` SHORT','Signature_'),
        @('LaunchCondition','`Condition` CHAR(255) NOT NULL, `Description` CHAR(255) NOT NULL','Condition'),
        @('Upgrade','`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` LONG NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL','UpgradeCode`,`VersionMin`,`VersionMax`,`Language`,`Attributes'),
        @('CustomAction','`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255), `ExtendedType` LONG','Action'),
        @('InstallExecuteSequence','`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT','Action'),
        @('InstallUISequence','`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT','Action')
    )
    foreach($schema in $schemas){New-MsiTable $schema[0] $schema[1] $schema[2]}
}
