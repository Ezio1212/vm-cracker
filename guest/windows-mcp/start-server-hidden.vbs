Set sh = CreateObject("WScript.Shell")
cmd = sh.ExpandEnvironmentStrings("%USERPROFILE%\.windows-mcp\start-server.cmd")
sh.Run "cmd.exe /c """ & cmd & """", 0, False
