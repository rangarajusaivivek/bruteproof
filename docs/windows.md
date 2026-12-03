# Windows RDP: the same rules on 4625 / 4624

Brute-force against exposed RDP is a classic ransomware entry point. The rules in
this repo are log-source-agnostic: `detection/parsers.py` maps Windows Security
events onto the same event model, and the validation shows the **same 42 alerts**
fire whether the v3 scenarios are written as sshd lines or as Windows events
(`tests/test_v3.py::test_windows_export_produces_identical_alerts`).

| Windows field | Maps to |
|---|---|
| EventID 4625 / 4624 | Failed / Accepted |
| LogonType 3 or 10 | kept: failed RDP under NLA is type 3, successful RDP is type 10. Everything else is dropped. |
| IpAddress | src_ip (`-` and loopback dropped) |
| TargetUserName | user (lower-cased; Windows names are case-insensitive) |
| SubStatus 0xC0000064 | invalid (the account does not exist): drives the dictionary rule |

## Export from a Windows host (PowerShell)

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddDays(-1)} |
  ForEach-Object {
    $x = [xml]$_.ToXml(); $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{
      TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o'); EventID = $_.Id
      TargetUserName = $d.TargetUserName; IpAddress = $d.IpAddress
      LogonType = [int]$d.LogonType; SubStatus = $d.SubStatus
    } | ConvertTo-Json -Compress
  } | Out-File -Encoding utf8 security.jsonl
```

Then: `python3 sshwatch.py security.jsonl --config sshwatch.json`.

## In Splunk

All the searches in `splunk/detections.spl` read normalised fields through the
`ssh_auth` macro. To run them on Windows data from the Splunk Add-on for
Microsoft Windows, redefine the macro (Settings, Advanced search, Search macros):

```
index=wineventlog source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) (Logon_Type=3 OR Logon_Type=10)
| eval src_ip=Source_Network_Address, user=lower(mvindex(Account_Name,-1)),
       action=if(EventCode=4625,"failure","success"),
       EventType=if(EventCode=4625,"Failed password","Accepted password"),
       invalid_user=if(lower(Sub_Status)="0xc0000064","invalid user",null()),
       src_scope=if(cidrmatch("10.0.0.0/8",src_ip) OR cidrmatch("172.16.0.0/12",src_ip) OR cidrmatch("192.168.0.0/16",src_ip),"internal","external")
| search src_ip!="-"
```

Field names depend on the add-on version, so check one event first. Sigma
versions are in `sigma/windows/rdp.yml`, and convert with the rest.
