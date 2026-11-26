# kestrel

Noyau monolithique x86-64 écrit de zéro (C17 + NASM), booté en UEFI par Limine,
sous QEMU/OVMF puis sur matériel réel. Licence MIT.

Le contrat de travail, les décisions figées et l'état vérifié sont dans
[`PROMPT.md`](PROMPT.md), [`docs/STATE.md`](docs/STATE.md) et
[`docs/decisions.md`](docs/decisions.md). Jalons atteints : M0 à M10a
(squelette, CPU, mémoire, ordonnanceur, userland, VFS, stockage, compatibilité
Linux, réseau TCP/IP + TLS, affichage, xHCI/HID, durcissement).

## Dépendances

clang (cible `x86_64-none-elf`), `ld.lld`, `llvm-objcopy`, `llvm-nm`, `nasm`,
`qemu-system-x86_64`, `xorriso`, `mtools`, `python3`, et OVMF
(`edk2-x86_64-code.fd` + `edk2-i386-vars.fd`). Mbed TLS est un sous-module
(`third_party/mbedtls`).

Limine 12.10.0 doit être construit une fois :

```sh
./scripts/fetch-limine.sh          # affiche le dossier bin à passer à LIMINE_BIN
```

## Cibles

```sh
make                                        # kestrel.elf (~9 s depuis zéro)
make iso                                    # build/kestrel.iso (noyau strippé)
make run                                    # QEMU + OVMF, série sur stdio
make test                                   # suite noyau, code retour 0/1
make test-virtio                            # même suite avec un disque virtio ext2
make test-https                             # DHCP, DNS, TCP, TLS 1.3, HTTP 200
make test-usb                               # xHCI + clavier/souris HID via QMP
make test-display                           # framebuffer, CRC comparé à QMP
make test-kaslr                             # deux boots, deux dispositions
make test-fuzz                              # fuzzer d'appels système (90 000 appels)
make test-fuzz-parsers                      # trames, ELF, ext2, cpio mutés
make test-fuzz FUZZ_SEED=random             # graine tirée au boot (0x… pour rejouer)
make panic-test                             # panic et backtrace symbolisé
make soak                                   # 100 threads pendant 10 minutes
make debug                                  # QEMU figé + gdbstub (entrée sans KASLR)
KESTREL_SMP=1 make test                     # 1 CPU au lieu de 4 (toutes les cibles)
make LIMINE_BIN=/chemin/vers/bin run        # si Limine est ailleurs
```

`make debug` laisse QEMU en attente ; côté lldb (le `kestrel.elf` complet
garde ses informations de debug, l'ISO embarque une copie strippée) :

```
lldb kestrel.elf -o "gdb-remote 1234" -o "break kmain" -o continue
```

## Structure

| chemin | rôle |
|---|---|
| `src/entry.asm`, `src/main.c` | entrée `_start`, requêtes Limine, initialisation, aiguillage des modes de boot |
| `src/gdt.c`, `src/idt.c`, `src/exceptions.c` | GDT/TSS (IST pour #DF, NMI, #MC), IDT, exceptions |
| `src/pmm.c`, `src/paging.c`, `src/kmalloc.c`, `src/space.c` | mémoire physique, pagination W^X, slab, espaces utilisateur |
| `src/thread.c`, `src/lock.c` | threads, ordonnanceur, verrous, identités POSIX |
| `src/syscall.c`, `src/exec.c`, `src/elf.c` | appels système Linux x86-64, `execve` avec ASLR, chargeur ELF |
| `src/vfs.c`, `src/tmpfs.c`, `src/devfs.c`, `src/initrd.c`, `src/ext2*.c` | VFS avec permissions, systèmes de fichiers |
| `src/net.c`, `src/tcp.c`, `src/socket.c`, `src/https.c` | pile IPv4/TCP/UDP, sockets BSD, client HTTPS (Mbed TLS) |
| `src/virtio_*.c`, `src/xhci.c`, `src/pci.c` | pilotes virtio (blk, net, rng), xHCI + HID, PCI |
| `src/stack_guard.c` | canari de pile (`-fstack-protector-strong`) |
| `src/tests*.c` | suite de tests noyau (`make test`) |
| `linker.ld` | image higher-half à `0xffffffff80000000`, `.kallsyms` en lecture seule |
| `limine.conf` | entrées de boot : normal, test, panique, soak, wget, display, usb |

## Sécurité

Audit et correctifs : [`docs/security-audit-2026-11-25.md`](docs/security-audit-2026-11-25.md).
Durcissement M10a : [`docs/m10-hardening.md`](docs/m10-hardening.md)
(permissions POSIX, canari de pile, IST, ASLR utilisateur, W^X utilisateur,
effacement de la mémoire libérée, Mbed TLS réduit au client).

## Tests

Le noyau s'auto-teste quand sa ligne de commande contient `test` et sort via
`isa-debug-exit` : `0x10` passe, `0x11` échoue, ce qui donne le statut QEMU 33
et 35. `make test` traduit cela en code retour 0/1 et affiche le journal série.
