# 06 – Tests

## Stages

1. **Unit tests** for framing, SCB, header records, NETDATA, EBCDIC.
2. **Replaying captures.** Real connections (DEARN ↔ DRNMIG3T, recorded with Ferrite, and
   new tcpdump recordings) as test data: the decoder must understand every
   frame, the encoder must rebuild them byte for byte where the protocol
   allows it.
3. **Two njord instances against each other** (loopback).
4. **LAN: DRNMIG3A** (MVS 3.8, NJE38). First real partner. A separate link
   to the njord node (DRNMIG9A), apart from the DRNMIG3A–DEARN link.
5. **Local Hercules with VM and RSCS**, if available, for RSCS without risk.
6. **Internet: DEARN** (VM/ESA 2.4, RSCS). Only when 4 and 5 are stable, by
   arrangement, and with raw capture switched on.

## Test cases (per partner)

- Connect active, passive, both at the same time.
- Signon with different buffer sizes.
- Idle for hours without a drop.
- Partner restarts / cable pulled: clean reconnect.
- Message there and back, also via an intermediate node.
- `Q SYS` from us to the partner, and from the partner to us.
- File small/large, print/punch, NETDATA, in both directions.
- Several streams at the same time, FCS hold by the partner.
- Error cases: unknown node, target user does not exist.

## Compatibility matrix

Results so far (2026-12-02; details in 10):

| Function | RSCS (DEARN) | NJE38 (DRNMIG3A, Hercules) | NJE38 (DRNMIG3T, Ferrite) | JES2 | FUNET-NJE |
|---|---|---|---|---|---|
| Link, njord dials | yes (SYN NAK from RSCS) | yes | yes (`hello = "syn-nak"`) | – | – |
| Link, partner dials | yes | yes | yes | – | – |
| OPEN collision (NAK 03) | resolved itself | – | – | – | – |
| Messages, both ways | yes | yes | yes | – | – |
| Commands to the partner / from it | yes / yes | yes (`D ROUTES`) / refused with NJE030E (2026-11-20, cause open) | passed through only (9A ↔ 9B) | – | – |
| Files to njord (NETDATA, print) | yes, up to 178 records | yes | yes | – | – |
| Files from njord (NETDATA punch) | yes, CMS RECEIVE ok | yes | – | – | – |
| Forwarded through njord (9A) | yes | yes | yes | – | – |
| Held files, notice, PURGE/TRANSFER | yes | TRANSFER to it: yes | – | – | – |
| Long run | – | 123 h without a drop | – | – | – |

Not tested: several streams at the same time, FCS hold by the partner,
print files from njord, files over a few hundred records, JES2.
