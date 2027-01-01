# linux-rootkit-rules

Sigma, YARA and Suricata rules to hunt Linux rootkits and related activity, with test fixtures.

> **Status: experimental.** The rules have only been tested against synthetic data, not against real rootkits or production logs.

## Rules

| Rule | Format | Detects |
|---|---|---|
| [`linux_kernel_module_taint`](sigma/linux_kernel_module_taint.yml) | Sigma | Kernel tainted by an unsigned or out-of-tree module |
| [`linux_insmod_suspicious_path`](sigma/linux_insmod_suspicious_path.yml) | Sigma | `insmod` from `/tmp`, `/var/tmp` or `/dev/shm` |
| [`linux_ld_so_preload_modification`](sigma/linux_ld_so_preload_modification.yml) | Sigma | Changes to `/etc/ld.so.preload` |
| [`linux_log_tampering`](sigma/linux_log_tampering.yml) | Sigma | Audit disabled, audit rules deleted, logs erased |
| [`linux_lkm_rootkit_generic`](yara/linux_lkm_rootkit_generic.yar) | YARA | Kernel modules with strings typical of hooking |
| [`linux_ld_preload_rootkit_generic`](yara/linux_ld_preload_rootkit_generic.yar) | YARA | Shared libraries redefining file or directory functions |
| [`dns_tunneling`](suricata/dns_tunneling.rules) | Suricata | Repeated DNS queries with very long labels |
| [`icmp_tunneling`](suricata/icmp_tunneling.rules) | Suricata | Repeated oversized ICMP echo requests |

## Log sources

- `linux_kernel_module_taint`: kernel messages (syslog).
- `linux_insmod_suspicious_path`, `linux_log_tampering`: process creation events with `Image`, `CommandLine` and `CurrentDirectory` (for example Sysmon for Linux).
- `linux_ld_so_preload_modification`: auditd, with this watch:

  ```
  -w /etc/ld.so.preload -p wa -k ld_preload
  ```

## Testing

Run every command from the repository root.

The Python test scripts (`run_rule.py`, `make_fixtures.py`, `make_pcaps.py`) were written by Claude, an AI assistant made by Anthropic.

### Sigma

Requires `sigma-cli` and `pysigma-backend-sqlite`.

```bash
sigma check sigma/

# Rules are converted to SQL and run against JSON events
python3 tests/sigma/run_rule.py sigma/linux_insmod_suspicious_path.yml tests/sigma/insmod_*.jsonl
python3 tests/sigma/run_rule.py sigma/linux_ld_so_preload_modification.yml tests/sigma/preload_*.jsonl
python3 tests/sigma/run_rule.py sigma/linux_log_tampering.yml tests/sigma/tampering_*.jsonl

# The taint rule is keyword based: only its strings are checked
grep -F -e "signature and/or required key missing - tainting kernel" \
        -e "loading out-of-tree module taints kernel" tests/sigma/taint_*.log
```

### YARA

Requires [YARA-X](https://github.com/VirusTotal/yara-x). The sample files contain ELF metadata and strings only, no code. `tests/yara/make_fixtures.py` rebuilds them.

```bash
yr check yara/
yr scan yara/linux_lkm_rootkit_generic.yar tests/yara/positive
yr scan yara/linux_lkm_rootkit_generic.yar tests/yara/negative
yr scan yara/linux_ld_preload_rootkit_generic.yar tests/yara/positive
yr scan yara/linux_ld_preload_rootkit_generic.yar tests/yara/negative
```

### Suricata

The captures are synthetic. `tests/suricata/make_pcaps.py` rebuilds them.

```bash
mkdir -p /tmp/suri
suricata -r tests/suricata/positive/dns_long_labels.pcap -S suricata/dns_tunneling.rules -l /tmp/suri -k none
cat /tmp/suri/fast.log
```

## Known limitations

- **Taint rule:** legitimate unsigned modules (NVIDIA, VirtualBox, DKMS) also match.
- **insmod rule:** does not see modules loaded directly through `init_module` or `finit_module`, or from other directories such as `/home`.
- **ld.so.preload rule:** read access also matches if auditd records it. A write using a relative path may be missed (not verified).
- **Log tampering rule:** shell builtins and redirections (`unset HISTFILE`, `> file`) are not seen.
- **LKM YARA rule:** encrypted or obfuscated strings, and compressed modules (`.ko.xz`), are not detected.
- **LD_PRELOAD YARA rule:** the C library exclusion can be abused, and a library hooking a single function other than `readdir` is not detected.
- **DNS rule:** some antivirus and CDN services use long legitimate names; labels under 40 characters are not detected.
- **ICMP rule:** small payloads (100 bytes or less) and echo replies are not inspected.

## License

[MIT](LICENSE)
