/*
 * DonutCluster YARA Rules
 * 
 * Three rules covering the second-stage payload, the steganographic beacon
 * carrier framing, and the CFG1 configuration block.
 * All verified first-hand against recovered artifacts.
 *
 * TLP:CLEAR — yankywilson/donutcluster-AS138995
 */

rule DonutCluster_SecondStage_Payload
{
    meta:
        description = "Detects DonutCluster second-stage PE payload based on Chinese/Korean AV target list and operator-defined strings"
        author = "Yanky Wilson"
        date = "2026-05-12"
        hash_sha256 = "e91ed1b6602b553358b297f5c46f99c627d29f071abaf3280c2f7a32dbcab778"
        reference = "https://github.com/yankywilson/donutcluster-AS138995"
        tlp = "CLEAR"

    strings:
        // Chinese AV products — Qihoo 360
        $av_360_safe   = "360Safe.exe"   wide ascii
        $av_360_tray   = "360Tray.exe"   wide ascii
        $av_qax        = "QaxProcessManager.exe" wide ascii

        // Chinese AV products — Tencent QQ PC Manager
        $av_qq_tray    = "QQPCTray.exe"  wide ascii
        $av_qq_rt      = "QQPCRt.exe"    wide ascii

        // Chinese AV — Huorong
        $av_hips       = "HipsTray.exe"  wide ascii

        // Korean AV — AhnLab V3
        $av_ahn1       = "AYAgent.aye"   wide ascii
        $av_ahn2       = "v3lite4.exe"   wide ascii

        // Operator-defined strings
        $guid          = "47EAD770-C434-44E6-9C43-D4F2BA853E4C" ascii wide
        $fp3           = "FP3-" ascii
        $reg_key       = "MicrosoftUserAdmin" wide ascii
        $flag_offline  = "OFFLINE_ENABLED" ascii
        $flag_replace  = "REPLACE_ENABLED" ascii

        // Messenger checks — Asian-region targeting
        $wechat        = "wechat.exe"    wide ascii

    condition:
        uint16(0) == 0x5A4D and  // MZ header
        filesize < 5MB and
        (
            // AV target list — need 3+ Chinese/Korean AV checks
            (
                (#av_360_safe + #av_360_tray + #av_qax + #av_qq_tray +
                 #av_qq_rt + #av_hips + #av_ahn1 + #av_ahn2) >= 3
            )
            or
            // Operator-defined strings — any one is high-confidence
            $guid or $fp3 or ($reg_key and $flag_offline) or ($reg_key and $flag_replace)
        )
}


rule DonutCluster_Stego_Beacon_Framing
{
    meta:
        description = "Detects DonutCluster TCP/7070 steganographic beacon framing in network captures or memory"
        author = "Yanky Wilson"
        date = "2026-05-12"
        reference = "https://github.com/yankywilson/donutcluster-AS138995"
        tlp = "CLEAR"

    strings:
        // Primary magic + sub-header: 87 10 80 aa followed by tesd_key^123
        $magic_primary = { 87 10 80 AA 74 65 73 64 5F 6B 65 79 5E 31 32 33 }

        // Variant magic + sub-header: 7e 02 80 aa followed by fesd_key^123
        $magic_variant = { 7E 02 80 AA 66 65 73 64 5F 6B 65 79 5E 31 32 33 }

        // Carrier string — test_key_123 repeating (fingerprint of the channel)
        $carrier = "test_key_123test_key_123test_key_123" ascii

    condition:
        ($magic_primary or $magic_variant) and $carrier
}


rule DonutCluster_CFG1_Config_Block
{
    meta:
        description = "Detects DonutCluster CFG1 configuration block structure in payload or memory"
        author = "Yanky Wilson"
        date = "2026-05-12"
        reference = "https://github.com/yankywilson/donutcluster-AS138995"
        tlp = "CLEAR"

    strings:
        // CFG1 magic: 43 46 47 31
        $cfg1_magic = { 43 46 47 31 }

        // HXh protocol magic: 48 58 68 (client-side trigger for payload fetch)
        $hxh_magic = { 48 58 68 }

    condition:
        $cfg1_magic and $hxh_magic
}
