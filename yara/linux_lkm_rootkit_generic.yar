rule Linux_LKM_Rootkit_Generic 
{
    meta:
        author = "4nomaly"
        description = "Detects Linux kernel modules containing several strings typical of rootkit hooking (syscall table, kprobes, ftrace, directory listing)"
        date = "2027-01-01"
        version = "1.0"
        reference1 = "https://attack.mitre.org/techniques/T1547/006"
        reference2 = "https://attack.mitre.org/techniques/T1014"
        mitre_attack = "T1547.006, T1014"
        severity = "high"
        falsepositives = "Legitimate tracing, live patching or security modules (e.g. LKRG, SystemTap) and in-house kernel debugging modules"
    
    strings:
        $elf = { 7F 45 4C 46 } 
        $modinfo = "vermagic=" ascii 
        $hook1 = "sys_call_table" ascii
        $hook2 = "kallsyms_lookup_name" ascii
        $hook3 = "register_kprobe" ascii
        $hook4 = "ftrace_set_filter_ip" ascii
        $hook5 = "getdents64" ascii

    condition:
        $elf at 0
        and uint16(16) == 1
        and $modinfo
        and 2 of ($hook*)
}

