# Hourly publisher wrapper for Windows Task Scheduler.
# Registered as task "AFTERGLOW Hourly Publish".
$ErrorActionPreference = "Continue"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = "C:\Users\benso\AppData\Local\Programs\Python\Python312\python.exe"
$git = "C:\Users\benso\AppData\Local\Programs\@codebufffreebuff-desktop\resources\git\cmd\git.exe"
if (-not (Test-Path $py)) { $py = "python" }
if (-not (Test-Path $git)) { $git = "git" }
$env:AFTERGLOW_GIT = $git
& $py (Join-Path $dir "maintain.py")
& $py (Join-Path $dir "publish_hourly.py")
exit $LASTEXITCODE
