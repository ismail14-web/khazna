// Windows Hello (fingerprint or PIN). Windows keeps a signing key, normally in the TPM, that it
// only uses after a Hello gesture. Its signature over a fixed challenge is always the same, so it
// can serve as the secret that wraps the vault key: without the gesture there is no signature.
// It is reached through Windows PowerShell, so the app needs no native module.
import { execFile } from 'node:child_process';
import path from 'node:path';

const POWERSHELL = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');

// A constant: values reach it only through environment variables, never by building the text.
const SCRIPT = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime]
$null = [Windows.Security.Credentials.KeyCredentialRetrievalResult,Windows.Security.Credentials,ContentType=WindowsRuntime]
$null = [Windows.Security.Credentials.KeyCredentialOperationResult,Windows.Security.Credentials,ContentType=WindowsRuntime]
$null = [Windows.Storage.Streams.IBuffer,Windows.Storage.Streams,ContentType=WindowsRuntime]
Add-Type -Namespace Khazna -Name Win -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string n); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);'
$methods = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 }
$asOperation = @($methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1' })[0]
$asAction = @($methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
function Wait-Op($op, [type]$type) {
  $task = $asOperation.MakeGenericMethod($type).Invoke($null, @($op))
  $raised = $false
  while (-not $task.Wait(200)) {
    # The Hello box can open behind other windows; bring it forward once.
    if (-not $raised) {
      $h = [Khazna.Win]::FindWindow('Credential Dialog Xaml Host', [NullString]::Value)
      if ($h -ne [IntPtr]::Zero) { $null = [Khazna.Win]::SetForegroundWindow($h); $raised = $true }
    }
  }
  $task.Result
}
function Out-Result($value) { ConvertTo-Json -Compress $value; exit 0 }

$manager = [Windows.Security.Credentials.KeyCredentialManager]
# Windows PowerShell cannot convert the buffers Windows returns, so they are read through reflection.
$buffers = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions]
$toArray = @($buffers.GetMethods() | Where-Object { $_.Name -eq 'ToArray' -and $_.GetParameters().Count -eq 1 })[0]
$name = $env:KH_NAME
if ($env:KH_OP -eq 'check') { Out-Result @{ status = 'Success'; supported = [bool](Wait-Op ($manager::IsSupportedAsync()) ([bool])) } }
if ($env:KH_OP -eq 'delete') { $null = $asAction.Invoke($null, @($manager::DeleteAsync($name))).Wait(20000); Out-Result @{ status = 'Success' } }
$retrieval = [Windows.Security.Credentials.KeyCredentialRetrievalResult]
if ($env:KH_OP -eq 'create') { $key = Wait-Op ($manager::RequestCreateAsync($name, 0)) $retrieval }
else { $key = Wait-Op ($manager::OpenAsync($name)) $retrieval }
if ("$($key.Status)" -ne 'Success') { Out-Result @{ status = "$($key.Status)" } }
$challenge = $buffers::AsBuffer([Convert]::FromBase64String($env:KH_CHALLENGE))
$signed = Wait-Op ($key.Credential.RequestSignAsync($challenge)) ([Windows.Security.Credentials.KeyCredentialOperationResult])
if ("$($signed.Status)" -ne 'Success') { Out-Result @{ status = "$($signed.Status)" } }
Out-Result @{ status = 'Success'; signature = [Convert]::ToBase64String($toArray.Invoke($null, @($signed.Result))) }
`;

const MESSAGES = {
  UserCanceled: 'Windows Hello was cancelled.',
  UserPrefersPassword: 'Windows Hello was cancelled. Use your passphrase.',
  NotFound: 'The Windows Hello key is gone. Use your passphrase, then turn Windows Hello on again in Settings.',
  SecurityDeviceLocked: 'Windows Hello is locked. Lock your computer, sign in with your PIN, and try again.',
};

export class WindowsHello {
  _run(op, name = '', challenge = null) {
    const env = { ...process.env, KH_OP: op, KH_NAME: name, KH_CHALLENGE: challenge?.toString('base64') ?? '' };
    delete env.PSModulePath; // a PowerShell 7 value would stop Windows PowerShell finding its modules
    return new Promise((resolve, reject) => {
      execFile(POWERSHELL, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(SCRIPT, 'utf16le').toString('base64')],
        { env, timeout: 120000, windowsHide: true }, (error, stdout) => {
          let result;
          try { result = JSON.parse(stdout.trim().split('\n').pop()); } catch { /* reported below */ }
          if (!result) return reject(new Error(error?.killed ? 'Windows Hello took too long. Try again.' : 'Windows Hello could not be used. Use your passphrase.'));
          if (result.status !== 'Success') return reject(Object.assign(new Error(MESSAGES[result.status] ?? `Windows Hello failed (${result.status}). Use your passphrase.`), { status: result.status }));
          return resolve(result);
        });
    });
  }

  async available() { return (await this._run('check')).supported === true; }

  /** Makes a new key (Windows asks for a gesture) and returns its signature over `challenge`. */
  async create(name, challenge) { return Buffer.from((await this._run('create', name, challenge)).signature, 'base64'); }

  async sign(name, challenge) { return Buffer.from((await this._run('sign', name, challenge)).signature, 'base64'); }

  async delete(name) { await this._run('delete', name); }
}
