# Read only. The launcher supplies the path as data, never as PowerShell source.
$ErrorActionPreference = 'Stop'

try {
    $path = [IO.Path]::GetFullPath($env:PC_SCANNER_ACL_PATH)
    $mode = $env:PC_SCANNER_ACL_MODE
    $anchor = [IO.Path]::GetPathRoot($path)
    if ($anchor -notmatch '^[A-Za-z]:\\$' -or $mode -notin @('prepare', 'directory', 'tree')) {
        throw "Not a local cache path for mode '$mode': $path"
    }
    $drive = [IO.DriveInfo]::new($anchor)
    if ($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -notin @('NTFS', 'ReFS')) {
        throw "Cache requires a local fixed NTFS or ReFS volume: $anchor is $($drive.DriveType) $($drive.DriveFormat)"
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $userSid = $identity.User.Value
    $administrators = 'S-1-5-32-544'
    $system = 'S-1-5-18'
    $installer = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    # A setup from an administrator session leaves Administrators as the owner, and a later normal session must still
    # accept it. Administrators are trusted to write anyway, so their ownership adds no other account.
    $cacheOwners = @($userSid, $administrators)
    $trusted = @($userSid, $system, $administrators)
    $trustedAncestors = $trusted + $installer
    $sections = [Security.AccessControl.AccessControlSections]'Access,Owner'
    # Write data/append/EA/attributes, delete/delete-child, WRITE_DAC/WRITE_OWNER and generic write/all.
    $writeMask = 0x500D0156
    # Adding a new sibling to an ancestor does not give the caller rights over the verified child.
    $ancestorMask = $writeMask -band (-bnot 6)
    # Windows PowerShell 5 throws "Specified cast is not valid" for operators on byte-based enums such as AceFlags and
    # AceType (PowerShell issue 2310), so their values are compared as integers.
    $inheritOnlyFlag = [int][Security.AccessControl.AceFlags]::InheritOnly
    $accessAllowed = [int][Security.AccessControl.AceType]::AccessAllowed
    $accessDenied = [int][Security.AccessControl.AceType]::AccessDenied

    function Test-CacheEntry($entry, $attributes, [bool]$ancestor, [bool]$creatingChild = $false) {
        $role = 'cache entry'
        if ($ancestor) { $role = 'parent folder' }
        # Reparse, offline and recall-on-access flags. Do not traverse or hydrate them.
        if ($attributes -band 0x441400) {
            throw ('Unsupported attributes 0x{0:X} (reparse point, offline or recall on access) on {1} {2}' -f [int]$attributes, $role, $entry)
        }
        if ($attributes -band [IO.FileAttributes]::Directory) {
            $security = [IO.Directory]::GetAccessControl($entry, $sections)
        } else {
            $security = [IO.File]::GetAccessControl($entry, $sections)
        }
        # Raw ACL preserves unknown ACE types and distinguishes a null ACL (everyone has access).
        $raw = [Security.AccessControl.RawSecurityDescriptor]::new($security.GetSecurityDescriptorBinaryForm(), 0)
        $writers = $trusted
        $owners = $cacheOwners
        $mask = $writeMask
        if ($ancestor) {
            $writers = $trustedAncestors
            $owners = $trustedAncestors
            if (-not $creatingChild) { $mask = $ancestorMask }
        }
        if ($null -eq $raw.Owner -or $raw.Owner.Value -notin $owners) {
            throw "Untrusted owner '$($raw.Owner)' of $role $entry"
        }
        if ($null -eq $raw.DiscretionaryAcl) { throw "No access list (everyone has access) on $role $entry" }
        foreach ($ace in $raw.DiscretionaryAcl) {
            $aceType = [int]$ace.AceType
            $inheritOnly = ([int]$ace.AceFlags -band $inheritOnlyFlag) -ne 0
            if ($inheritOnly -and $ancestor -and -not $creatingChild) { continue }
            if ($aceType -eq $accessDenied) { continue }
            if ($aceType -ne $accessAllowed) {
                throw "Unsupported access entry type $($ace.AceType) on $role $entry"
            }
            if ($inheritOnly -and $ace.SecurityIdentifier.Value -eq 'S-1-3-0') { continue } # Creator Owner
            if (($ace.AccessMask -band $mask) -and $ace.SecurityIdentifier.Value -notin $writers) {
                throw ('Another account {0} can change {1} {2} (access 0x{3:X8}, flags {4})' -f
                    $ace.SecurityIdentifier.Value, $role, $entry, $ace.AccessMask, $ace.AceFlags)
            }
        }
    }

    function Test-CacheTree($folder) {
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($folder)) {
            $attributes = [IO.File]::GetAttributes($entry)
            Test-CacheEntry $entry $attributes $false
            if ($attributes -band [IO.FileAttributes]::Directory) { Test-CacheTree $entry }
        }
    }

    $directories = [Collections.Generic.Stack[string]]::new()
    for ($directory = [IO.DirectoryInfo]::new($path); $null -ne $directory; $directory = $directory.Parent) {
        $directories.Push($directory.FullName)
    }
    if ($directories.Count -lt 2) { throw "A drive root cannot be used as a cache: $path" }
    $parent = $null
    while ($directories.Count -gt 0) {
        $entry = $directories.Pop()
        try {
            $attributes = [IO.File]::GetAttributes($entry)
        } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            if ($mode -ne 'prepare' -or $null -eq $parent) { throw }
            # Another account must not be able to create one of the missing directories first.
            Test-CacheEntry $parent ([IO.File]::GetAttributes($parent)) $true $true
            break
        }
        if (-not ($attributes -band [IO.FileAttributes]::Directory)) { throw "Not a cache directory: $entry" }
        Test-CacheEntry $entry $attributes ($directories.Count -gt 0)
        $parent = $entry
    }
    if ($mode -eq 'tree') { Test-CacheTree $path }
    [Console]::Out.WriteLine('private')
    exit 0
} catch {
    # One line for the launcher's refusal message: the entry and the account, attribute or error that failed, and where.
    $where = ''
    if ($_.InvocationInfo.ScriptLineNumber -gt 0) { $where = " (verifier line $($_.InvocationInfo.ScriptLineNumber))" }
    $line = 'refused: ' + ($_.Exception.Message -replace '\s+', ' ').Trim() + $where + "`n"
    # UTF-8 bytes on the raw handle: the console code page would garble a non-ASCII folder name.
    $bytes = [Text.Encoding]::UTF8.GetBytes($line)
    $stream = [Console]::OpenStandardError()
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
    exit 1
}
