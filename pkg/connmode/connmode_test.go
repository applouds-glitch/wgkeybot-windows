package connmode

import (
	"testing"
	"time"
)

// Android ConnectionModeTest and DnsOfferTest (27766611), for the two modes
// Windows has.

var wireguard = Settings{PeerType: "wireguard", WrapKey: "5a5a", Peer: "192.0.2.7:56000"}

func TestDNSModeIsOfferedOnlyForAWrappedWireGuardConfig(t *testing.T) {
	if !Offered(DNS, wireguard) || !Offered(Standard, wireguard) {
		t.Fatal("a wireguard config with a WRAP key and IPPort has both modes")
	}
	for name, s := range map[string]Settings{
		"proxy_v2":     {PeerType: "proxy_v2", WrapKey: "5a5a", Peer: "192.0.2.7:56000"},
		"srtp":         {PeerType: "srtp", WrapKey: "5a5a", Peer: "192.0.2.7:56000"},
		"no WRAP key":  {PeerType: "wireguard", WrapKey: " ", Peer: "192.0.2.7:56000"},
		"no IPPort":    {PeerType: "wireguard", WrapKey: "5a5a"},
		"no peer type": {WrapKey: "5a5a", Peer: "192.0.2.7:56000"},
	} {
		if Offered(DNS, s) {
			t.Errorf("%s: the DNS mode is offered", name)
		}
		if !Offered(Standard, s) {
			t.Errorf("%s: the standard mode is not", name)
		}
		if got := InEffect(DNS, s); got != Standard {
			t.Errorf("%s: a stored DNS choice is in effect (%v)", name, got)
		}
	}
	if got := InEffect(DNS, wireguard); got != DNS {
		t.Errorf("the DNS mode chosen for a config that has it: %v", got)
	}
}

func TestStoredModeReadsAsOneOfTheTwo(t *testing.T) {
	for in, want := range map[string]Mode{"dns": DNS, " dns ": DNS, "standard": Standard, "": Standard,
		"compatible": Standard, "reserve": Standard, "something new": Standard} {
		if got := Parse(in); got != want {
			t.Errorf("Parse(%q) = %v, want %v", in, got, want)
		}
	}
	if DNS.Name() != "Резервный" || Standard.Name() != "Основной" {
		t.Error("the modes' names are Android's")
	}
}

const net = "192.168.1.1 (if 12)"

var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func offer(reason Reason, fs Failures, network string, dnsOffered bool, mode Mode) bool {
	return ShouldOffer(reason, fs, network, now, dnsOffered, mode)
}

func TestOneTransportFailingIsNotEnough(t *testing.T) {
	udpOnly := Failures{UDP: &Failure{now.Add(-time.Second), net}}
	if offer(RelaysUnanswered, udpOnly, net, true, Standard) {
		t.Error("UDP alone")
	}
	tcpOnly := Failures{TCP: &Failure{now.Add(-time.Second), net}}
	if offer(RelaysUnanswered, tcpOnly, net, true, Standard) {
		t.Error("TCP alone")
	}
}

func TestUDPAndTCPBothFailingOnThisNetworkOffersIt(t *testing.T) {
	both := Failures{UDP: &Failure{now.Add(-20 * time.Minute), net}, TCP: &Failure{now.Add(-time.Second), net}}
	if !offer(RelaysUnanswered, both, net, true, Standard) {
		t.Error("both failed on this network")
	}
	// In either order.
	if !offer(RelaysUnanswered, Failures{UDP: both.TCP, TCP: both.UDP}, net, true, Standard) {
		t.Error("in the other order")
	}
}

func TestAFailureOnAnotherNetworkOrLongAgoDoesNotCount(t *testing.T) {
	otherNet := Failures{UDP: &Failure{now.Add(-time.Second), "10.0.0.1 (if 3)"}, TCP: &Failure{now.Add(-time.Second), net}}
	if offer(RelaysUnanswered, otherNet, net, true, Standard) {
		t.Error("a failure on another network counted")
	}
	// The same gateway behind another interface is another network.
	sameGW := Failures{UDP: &Failure{now.Add(-time.Second), "192.168.1.1 (if 7)"}, TCP: &Failure{now.Add(-time.Second), net}}
	if offer(RelaysUnanswered, sameGW, net, true, Standard) {
		t.Error("a failure behind another interface counted")
	}
	old := Failures{UDP: &Failure{now.Add(-Window - time.Millisecond), net}, TCP: &Failure{now.Add(-time.Second), net}}
	if offer(RelaysUnanswered, old, net, true, Standard) {
		t.Error("a failure older than the window counted")
	}
	future := Failures{UDP: &Failure{now.Add(time.Hour), net}, TCP: &Failure{now.Add(-time.Second), net}}
	if offer(RelaysUnanswered, future, net, true, Standard) {
		t.Error("a failure from the future (clock moved back) counted")
	}
	// No network known now: nothing to match them against.
	none := Failures{UDP: &Failure{now.Add(-time.Second), ""}, TCP: &Failure{now.Add(-time.Second), ""}}
	if offer(RelaysUnanswered, none, "", true, Standard) {
		t.Error("failures with no network counted")
	}
}

func TestVKNotAnsweringAtAllOffersItAtOnce(t *testing.T) {
	if !offer(VKUnreachable, Failures{}, net, true, Standard) {
		t.Error("VK unreachable")
	}
	if !offer(VKUnreachable, Failures{}, "", true, Standard) {
		t.Error("VK unreachable needs no network to match")
	}
}

func TestNotForAConfigWithoutTheDNSModeNorWhenItIsTheModeThatFailed(t *testing.T) {
	both := Failures{UDP: &Failure{now.Add(-time.Second), net}, TCP: &Failure{now.Add(-time.Second), net}}
	if offer(RelaysUnanswered, both, net, false, Standard) {
		t.Error("offered to a config without it")
	}
	if offer(VKUnreachable, both, net, true, DNS) {
		t.Error("offered when it is the mode that failed")
	}
	if offer(NoReason, both, net, true, Standard) {
		t.Error("offered for no reason")
	}
}

func TestAFailureIsBookedAgainstItsTransport(t *testing.T) {
	f := Failures{}.With(true, &Failure{now, net}).With(false, &Failure{now.Add(-5), net})
	if f.TCP == nil || *f.TCP != (Failure{now, net}) || f.UDP == nil || *f.UDP != (Failure{now.Add(-5), net}) {
		t.Fatalf("%+v", f)
	}
	if f.With(true, nil).TCP != nil || f.With(true, nil).UDP == nil {
		t.Error("clearing one transport's failure")
	}
}
