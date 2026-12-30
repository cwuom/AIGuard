import Testing
@testable import AIGuardCore

struct IPv6ServiceTests {
    @Test func automaticRetainsLinkLocalAndRestoresOriginalMode() {
        let original = IPv6ServiceMode(info: "DHCP Configuration\nIPv6: Automatic\nIPv6 IP address: none")
        let change = original.protection(saved: nil)
        #expect(change.argument == "-setv6LinkLocal")
        #expect(change.backup == "Automatic")

        let active = IPv6ServiceMode(info: "IPv6: Link-local only")
        #expect(active.protection(saved: change.backup).argument == nil)
        #expect(active.protection(saved: change.backup).backup == "Automatic")
        #expect(active.restoreArgument(saved: "Automatic") == "-setv6automatic")
    }

    @Test func upgradesOnlyOffServicesWithAnOriginalModeBackup() {
        let off = IPv6ServiceMode(info: "IPv6: Off")
        for original in ["Automatic", "LinkLocal"] {
            let change = off.protection(saved: original)
            #expect(change.argument == "-setv6LinkLocal")
            #expect(change.backup == original)
        }
        #expect(off.restoreArgument(saved: "LinkLocal") == "-setv6LinkLocal")
        #expect(off.restoreArgument(saved: "Automatic") == "-setv6automatic")
        #expect(off.protection(saved: "invalid").argument == nil)
    }

    @Test func respectsUserChoicesAndUnknownServiceModes() {
        for info in ["IPv6: Off", "IPv6: LinkLocal", "IPv6: Manual", "IPv6: Unknown", ""] {
            let change = IPv6ServiceMode(info: info).protection(saved: nil)
            #expect(change.argument == nil)
            #expect(change.backup == nil)
        }
        #expect(IPv6ServiceMode(info: "IPv6: Manual").restoreArgument(saved: "Automatic") == nil)
        #expect(IPv6ServiceMode(info: "").restoreArgument(saved: "Automatic") == nil)
        #expect(IPv6ServiceMode(info: "IPv6: LinkLocal").restoreArgument(saved: "bad") == nil)
    }

    @Test func preservesValidBackupsAndRepairsInvalidOnesBeforeRestricting() {
        let automatic = IPv6ServiceMode(info: "IPv6: Automatic")
        #expect(automatic.protection(saved: "bad").backup == "Automatic")
        #expect(automatic.protection(saved: "LinkLocal").backup == "LinkLocal")
        #expect(IPv6ServiceMode(info: "").protection(saved: "Automatic").backup == "Automatic")
        #expect(IPv6ServiceMode(info: "IPv6: Manual").protection(saved: "Automatic").backup == nil)
    }
}
