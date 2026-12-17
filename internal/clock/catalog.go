package clock

// Levels of a finding.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels: bad above warn above info.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	KindServer = "server"
	KindClient = "client"
	KindNet    = "network"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what the finding means and why it matters.
	Why string `json:"why"`
	// Fix says what to do about it.
	Fix string `json:"fix"`
}

// Checks is every finding tickwise can raise, worst first.
var Checks = []Check{
	{"clock-error", Bad, "Clock far off",
		"A client's clock is more than a second away from the time its servers agree on. Certificates, Kerberos tickets, log correlation, two-factor codes and scheduled jobs all break at this distance, and ntpd will step the clock or give up.",
		"Check that the client's time service is running and can reach its servers, and look for a hypervisor or a dying clock battery fighting it. Step the clock once, then let the service hold it."},
	{"falseticker", Bad, "Server disagrees with the others",
		"A server's time differs from the time the other servers agree on by more than the tolerance. Clients that use only this server, or two servers of which this is one, follow it away from the right time.",
		"Look at the server's own upstream and reference clock. Give clients at least four servers so they can outvote one that is wrong, and remove this one until it is fixed."},
	{"unsynced-server", Bad, "Server answers without being synchronised",
		"A server answers clients with the leap indicator set to 'alarm' or stratum 16: it has no good time to give. Clients that accept it anyway, or that have nothing else, drift.",
		"Fix the server's upstream or reference clock. Clients should list servers that are synchronised; check the ones that kept asking this one."},
	{"spoofed-reply", Bad, "Reply that answers no request",
		"A server reply reached a client with an origin timestamp that matches nothing the client sent, or the client never asked that server. An off-path attacker forging replies, or replaying old ones, tries to move the client's clock this way; a careful client discards them, but the attempt is real.",
		"Use NTS (RFC 8915) or symmetric keys so forged replies are rejected by their authentication, and look for the source of the replies at the network edge."},
	{"monlist", Bad, "Server answers monlist",
		"A server answered a mode 7 monlist request, which returns up to 600 recent client addresses in many packets for one small request. Attackers use such servers to amplify floods towards a forged source address, and the list itself leaks who talks to the server.",
		"Upgrade ntpd or turn off mode 7 ('disable monitor', 'restrict default noquery'). Block mode 6 and 7 from outside the management network."},
	{"amplification", Bad, "Control traffic far larger than its requests",
		"A server sent much more control or private-mode data to an address than that address asked for: a reflection attack using the server against a forged source.",
		"Restrict control queries with 'noquery' and filter mode 6 and 7 at the edge. Tell the owner of the target address."},
	{"kiss-deny", Bad, "Server refuses a client",
		"A server sent a kiss-o'-death with the code DENY or RSTR: it will not serve this client. The client loses that source and may be left with too few servers, or none.",
		"Check the server's access rules and whether the client should be using it at all; point the client at servers that serve it."},
	{"stratum-loop", Bad, "Servers take time from each other",
		"Following the reference IDs, a server synchronises from a server that synchronises, directly or through others, back from the first. A loop has no real time source: the servers agree with each other while drifting together.",
		"Give each server an upstream outside the loop, a reference clock or public servers, and peer only between servers of the same stratum."},
	{"offset", Warn, "Clock off",
		"A client's clock is further from the time its servers agree on than the policy allows (128 ms by default, where ntpd starts to step the clock).",
		"Watch whether it settles. A clock that stays off usually has too few servers, a long and uneven path to them, or something else adjusting it."},
	{"jitter", Warn, "Unsteady offset",
		"The offset of a client to a server changes a lot from one poll to the next. The path is congested or asymmetric, or the client's clock is unstable; either way its time is only as good as the jitter.",
		"Use a server closer to the client, with fewer hops and less load on the path."},
	{"delay", Warn, "Long round trip",
		"Requests to a server take long to come back. Half the round trip bounds how wrong the time can be when the path is asymmetric.",
		"Use a server closer to the client."},
	{"root-distance", Warn, "Far from the reference clock",
		"Half the server's root delay plus its root dispersion is above the limit (1.5 s by default, where ntpd stops trusting a server). The server is many hops or a long time away from a reference clock.",
		"Synchronise the server from a better upstream, or give clients other servers."},
	{"stale-reference", Warn, "Reference not updated",
		"The server's reference timestamp, when it last set its clock, is more than an hour old although it still claims a stratum. It has probably lost its upstream and is freewheeling.",
		"Check the server's upstream connectivity and its time service logs."},
	{"unknown-server", Warn, "Server not in the policy",
		"Clients take time from a server the policy does not list.",
		"If the server is ours, add it to the policy. If not, change the clients' configuration, or DHCP option 42, to point at listed servers."},
	{"policy-drift", Warn, "Differs from the policy",
		"A listed server announces a higher stratum than the policy allows.",
		"Look at the server's upstream, or correct the policy."},
	{"no-auth", Warn, "Exchanges not authenticated",
		"The policy requires authenticated time, but a client and server exchange it with less: no MAC or NTS, or only symmetric keys where NTS is required. Unauthenticated replies can be forged by anyone on the path.",
		"Configure NTS on clients and servers (chrony and ntpd-rs support it) or at least symmetric keys."},
	{"control-query", Warn, "Server answers control queries",
		"A server answered mode 6 or mode 7 queries from a host outside the control list (or, without a policy, from anyone). Control queries reveal the server's configuration and peers, and large answers can be abused for amplification.",
		"Add 'restrict default noquery' (or chrony's 'cmdallow' only for management hosts) and filter mode 6 and 7 at the edge."},
	{"kiss-rate", Warn, "Server asks a client to slow down",
		"A server sent a kiss-o'-death with the code RATE: the client polls more often than the server allows. The client must back off and may lose the server.",
		"Raise the client's minimum poll interval and drop 'burst' for servers you do not own."},
	{"fast-poll", Warn, "Client polls too often",
		"A client asks a server for time more often than every eight seconds in steady state. Public servers rate-limit or block such clients, and it hints at a broken or misconfigured client.",
		"Use the defaults of the time service (64 to 1024 seconds); keep iburst for start-up only."},
	{"old-version", Warn, "Old protocol version",
		"An NTP message used version 1 or 2. Such clients are very old, often embedded, and lack the protections of later versions.",
		"Update or replace the device, or keep it on a network where its time does not matter."},
	{"malformed", Warn, "Malformed NTP message",
		"A message on port 123 could not be read as NTP: too short, an unknown version, mode 0, or extension fields that do not add up. Scanners, fuzzers and other protocols on the port send such messages.",
		"Find the sender. If it is a scan, make sure only the time servers expose port 123."},
	{"leap-pending", Info, "Leap second announced",
		"A server announces a leap second at the end of the month. Clients that do not get the announcement from any of their servers step by a second afterwards.",
		"Make sure every server announces the same; check how applications handle the extra or missing second, or smear it on all servers alike."},
	{"broadcast", Info, "Broadcast time",
		"A server sends time in broadcast mode. Clients listening to broadcasts cannot measure the path delay, and without authentication anyone on the segment can send them time.",
		"Prefer client mode with several servers; if broadcast is needed, authenticate it."},
	{"symmetric", Info, "Symmetric peers",
		"Two hosts exchange time in symmetric mode: each may set the other's clock. Without authentication a forged peer can do the same.",
		"Authenticate peers with keys, and peer only servers of the same stratum."},
	{"kiss", Info, "Kiss-o'-death",
		"A server sent a kiss-o'-death with a code other than DENY, RSTR or RATE, such as INIT or STEP: it is telling the client something about its state.",
		"Usually nothing; look at the server if it keeps sending them."},
}

// CheckFor returns the check of a code.
func CheckFor(code string) Check {
	for _, c := range Checks {
		if c.Code == code {
			return c
		}
	}
	return Check{Code: code, Level: Warn, Title: code}
}
