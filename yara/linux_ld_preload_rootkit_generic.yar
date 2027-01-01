import "elf"

rule Linux_LD_Preload_Rootkit_Generic

{
    meta:
        author = "4nomaly"
        description = "Detects Linux shared libraries that redefine file or directory functions (readdir, fopen, stat, open), a technique used by LD_PRELOAD userland rootkits to hide files and processes"
        date = "2027-01-01"
        version = "1.0"
        reference1 = "https://attack.mitre.org/techniques/T1574/006/"
        reference2 = "https://man7.org/linux/man-pages/man8/ld.so.8.html"
        mitre_attack = "T1574.006, T1014"
        severity = "high"
        falsepositives = "Libraries that intercept file calls by design (fakeroot, fakechroot, sandboxing, tracing or backup tools), sanitizer runtimes"
    
    strings:
        $dlsym   = "dlsym" fullword
        $netstat = "/proc/net/tcp"
        $preload = "ld.so.preload"

    condition:
        uint32(0) == 0x464C457F
        and elf.type == elf.ET_DYN
        and filesize < 10MB
        and any of them
        and not for any s in elf.dynsym : (
            s.shndx != 0 and
            (s.name == "__libc_start_main" or s.name == "gnu_get_libc_version")
        )
        and (
            for any s in elf.dynsym : (
                s.shndx != 0 and (s.name == "readdir" or s.name == "readdir64")
            )
            or for 2 s in elf.dynsym : (
                s.shndx != 0 and (
                    s.name == "fopen" or s.name == "fopen64" or
                    s.name == "open" or s.name == "open64" or
                    s.name == "stat" or s.name == "stat64" or
                    s.name == "lstat" or s.name == "lstat64" or
                    s.name == "__xstat" or s.name == "__xstat64" or
                    s.name == "access" or s.name == "unlink"
                )
            )
        )
}
