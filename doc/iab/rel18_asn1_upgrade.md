# Duranta UE Rel-18.8.0 NR RRC ASN.1 Upgrade (`nr-rrc-18.8.0.asn1`)

**Req-ID:** `REQ-IAB-ASN1-001`  
**3GPP Baseline:** TS 38.331 v18.8.0 (NR RRC), TS 38.340 (BAP), TS 38.401 (Architecture)  
**Branch:** `feat/iab-mt-rel18` (`src/openairinterface5g`)

---

## 1. Overview

Duranta UE's NR RRC ASN.1 grammar (`openair2/RRC/NR/MESSAGES/CMakeLists.txt`) is upgraded from `17.3.0` (`nr-rrc-17.3.0.asn1`) to `18.8.0` (`openair2/RRC/NR/MESSAGES/ASN.1/nr-rrc-18.8.0.asn1` and `ASN.1/nr-rrc-18.8.0.cmake`), aligning Duranta UE's NR RRC UPER/APER codec bit-for-bit with OCUDU's Rel-18.8.0 RRC ASN.1 baseline and exposing Rel-16 IAB, Rel-17 eIAB, and Rel-18 Mobile IAB (mIAB) Information Elements.

`nr-rrc-18.8.0.asn1` is kept **100% verbatim** from 3GPP TS 38.331 v18.8.0 with zero grammar modifications.

---

## 2. `CA-BandwidthClassNR-r17` C Identifier Collision Resolution (UPER-Preserving)

### 2.1 Root Cause

In `openair2/RRC/NR/MESSAGES/ASN.1/nr-rrc-18.8.0.asn1:15101`, TS 38.331 defines:

```asn1
CA-BandwidthClassNR-r17 ::=         ENUMERATED {r, s, t, u, ...}
```

When `/opt/asn1c/bin/asn1c` (`mouse07410/asn1c`, v0.9.29) generates C code with `ASN1C_PREFIX=NR_`, it derives both:
- Enumerator identifier `<Prefix><TypeName>_<asn1_id>` -> `NR_CA_BandwidthClassNR_r17_t = 2,`
- Type alias `<Prefix><TypeName>_t` -> `typedef long NR_CA_BandwidthClassNR_r17_t;`

Inside `NR_CA-BandwidthClassNR-r17.h`, both symbols share the exact same C identifier `NR_CA_BandwidthClassNR_r17_t`, causing compilation to fail on every translation unit including `NR_UE-NR-Capability.h`:

```text
error: 'NR_CA_BandwidthClassNR_r17_t' redeclared as different kind of symbol
note: previous definition of 'NR_CA_BandwidthClassNR_r17_t' with type 'enum NR_CA_BandwidthClassNR_r17'
```

Exhaustive scanning across all 2,684 generated headers confirmed `NR_CA-BandwidthClassNR-r17.h` is the sole enum/typedef collision in `nr-rrc-18.8.0.asn1`.

### 2.2 Build-Time Post-Processing Solution

In `openair2/RRC/NR/MESSAGES/CMakeLists.txt`, when `NR_RRC_RELEASE VERSION_EQUAL "18.8.0"`, `run_asn1c(...)` is replaced with an explicit `add_custom_command(...)` that:
1. Invokes `${ASN1C_EXEC}` with `ASN1C_PREFIX=NR_` and the exact NR RRC flags (`-pdu=all -fcompound-names -gen-UPER -no-gen-BER -no-gen-JER -no-gen-OER -gen-APER -no-gen-example -findirect-choice`).
2. Immediately post-processes `${CMAKE_CURRENT_BINARY_DIR}/NR_CA-BandwidthClassNR-r17.h` via `python3` in the **same custom command** (before any `asn1_nr_rrc` compilation target runs), renaming only the enumerator value:
   - `NR_CA_BandwidthClassNR_r17_t\t= 2,` -> `NR_CA_BandwidthClassNR_r17_t_val\t= 2,`
   - Asserts `NR_CA_BandwidthClassNR_r17_t_val` is present so unexpected `asn1c` output fails fast.
3. Includes `${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt` in `DEPENDS` so CMake/Ninja regenerates cleanly on build-script changes.
4. Keeps `run_asn1c(...)` in the `else()` branch so legacy `16.4.1` and `17.3.0` builds remain unchanged.

### 2.3 Proof of Identical UPER / APER Bit Encoding

- `nr-rrc-18.8.0.asn1` is untouched.
- `typedef long NR_CA_BandwidthClassNR_r17_t;` is untouched (preserving all callers such as `NR_BandParameters-v1770.h` and `NR_BandParameters-v1780.h`).
- `NR_CA-BandwidthClassNR-r17.c` is untouched:
  - `asn_PER_type_NR_CA_BandwidthClassNR_r17_constr_1` retains `{ APC_CONSTRAINED | APC_EXTENSIBLE, 2, 2, 0, 3 }` (`(0..3,...)`).
  - `asn_MAP_NR_CA_BandwidthClassNR_r17_value2enum_1` retains `{ 2, 1, "t" }` and `asn_MAP_NR_CA_BandwidthClassNR_r17_enum2value_1` retains index `2`.
- Consequently, the UPER wire encoding for value `2` (`t`) remains the exact 1-byte sequence `0x40` (`0` extension bit + `10` 2-bit constrained index + `00000` padding), verified by `test_asn1_msg` (`ca_bandwidth_class_nr_r17_uper_roundtrip`).

---

## 3. v17.3.0 -> v18.8.0 C Struct Field Diff (`SL-SyncConfig-r16`)

Across all NR-RRC-dependent translation units in `nr-uesoftmodem`, `oai_zmqdevif`, `nr_rrc`, `asn1_nr_rrc`, `nr_pdcp`/`nr_rlc`, `NGAP`, and `test_asn1_msg`, only one C struct field changed between TS 38.331 v17.3.0 and v18.8.0:

| Item | v17.3.0 | v18.8.0 |
| :--- | :--- | :--- |
| ASN.1 Definition (`SL-SyncConfig-r16`) | `sl-filterCoefficient-r16` (`nr-rrc-17.3.0.asn1:18353`) | `sl-FilterCoefficient-r16` (`nr-rrc-18.8.0.asn1:24482`) |
| Generated C Member (`NR_SL-SyncConfig-r16.h:57`) | `sl_filterCoefficient_r16` | `sl_FilterCoefficient_r16` |
| Updated Call Site | `openair2/RRC/NR_UE/rrc_sl_preconfig.c:51` | `sl_syncconfig->sl_FilterCoefficient_r16 = NULL;` |

No other C/C++ file in `openairinterface5g` references `sl_filterCoefficient_r16`.

---

## 4. Exposed Rel-16 / Rel-17 / Rel-18 IAB & Mobile IAB (mIAB) IEs

The Rel-18.8.0 grammar exposes the complete NR RRC IAB, eIAB, and mIAB signaling surface required by Duranta `IAB-MT` in Phases 1–8:

| 3GPP TS 38.331 v18.8.0 IE / Message | Clause / ASN.1 Line | Generated C Header & Struct Path | Purpose (IAB / mIAB) |
| :--- | :--- | :--- | :--- |
| `PLMN-IdentityInfo.iab-Support-r16`, `mobileIAB-Support-r18` | §6.3.2 (`9031`, `9037`), `NPN-IdentityInfo-r16` (`10109`, `10116`) | `NR_PLMN-IdentityInfo.h` (`ext1->iab_Support_r16`, `ext3->mobileIAB_Support_r18`), `NR_NPN-IdentityInfo-r16.h` | Cell broadcast indication of Rel-16 IAB and Rel-18 mIAB donor/parent support in SIB1 |
| `SIB1-v1800-IEs.mobileIAB-Cell-r18` | §6.2.2 (`1974`) | `NR_SIB1-v1800-IEs.h` (`mobileIAB_Cell_r18`) | Cell-level indication that cell is a mobile IAB-DU cell |
| `RRCSetupComplete-v1610-IEs.iab-NodeIndication-r16` | §6.2.2 (`1646`) | `NR_RRCSetupComplete-v1610-IEs.h` (`iab_NodeIndication_r16`) | IAB-MT indication during RRC Setup Complete (TS 38.331 §5.3.3.4) |
| `RRCSetupComplete-v1800-IEs.mobileIAB-NodeIndication-r18` | §6.2.2 (`1669`) | `NR_RRCSetupComplete-v1800-IEs.h` (`mobileIAB_NodeIndication_r18`) | Rel-18 mIAB-MT indication during RRC Setup Complete |
| `BAP-Config-r16` | §6.3.2 (`1023`) | `NR_BAP-Config-r16.h` via `NR_RRCReconfiguration-v1610-IEs.h` (`bap_Config_r16`) | 10-bit `bap_Address_r16`, `defaultUL_BAP_RoutingID_r16`, 16-bit `defaultUL_BH_RLC_Channel_r16`, `flowControlFeedbackType_r16` |
| `IAB-IP-AddressConfigurationList-r16` | §6.3.2 (`1044`) | `NR_IAB-IP-AddressConfigurationList-r16.h`, `NR_IAB-IP-Address-r16.h` | Backhaul TNL IPv4/IPv6/IPv6-Prefix add/mod/release (`f1-C`, `f1-U`, `non-F1`, `all-Traffic`) and `iab_donor_DU_BAP_Address_r16` |
| `BH-RLC-ChannelConfig-r16` | §6.3.2 (`4657`) | `NR_CellGroupConfig.h` (`ext2->bap_Address_r16`, `ext2->bh_RLC_ChannelToAddModList_r16`), `NR_BH-RLC-ChannelConfig-r16.h` | Backhaul RLC channel setup/mod/release with 16-bit `bh_RLC_ChannelID_r16` and extended logical channel ID (`320..65855`) |
| `IAB-ResourceConfig-r17` | §6.3.2 (`5169`) | `NR_CellGroupConfig.h` (`ext4->iab_ResourceConfigToAddModList_r17`), `NR_IAB-ResourceConfig-r17.h` | Rel-17 IAB-MT/DU TDM/FDM/SDM enhanced resource multiplexing configuration |
| `IABOtherInformation-r16` | §6.2.2 (`405`) | `NR_UL-DCCH-MessageType.h` (`c2 -> iabOtherInformation_r16`), `NR_IABOtherInformation-r16-IEs.h` | IAB-MT UL RRC IP address request (`iab_IP_Request_r16`) and IP usage report (`iab_IP_Report_r16`) |
| `BAP-Parameters-r16`, `BAP-Parameters-v1700`, `UE-NR-Capability` IAB flags | §6.3.3 (`22285`, `22290`) | `NR_UE-NR-Capability-v1610.h`, `NR_UE-NR-Capability-v1700.h`, `NR_BAP-Parameters-r16.h`, `NR_BAP-Parameters-v1700.h` | `flowControlBH_RLC_ChannelBased_r16`, `flowControlRouting_ID_Based_r16`, `bapHeaderRewriting_Rerouting_r17`, `bapHeaderRewriting_Routing_r17`, `bh_RLF_Indication_r16`, `bh_RLF_DetectionRecovery_Indication_r17` |
