package nickres

import "testing"

func TestReserved(t *testing.T) {
	c := New(true, "GhostNet", []string{"Ghost*Bot", "Lindb88"})
	reserved := []string{
		// Exact service names, any case.
		"NickServ", "nickserv", "CHANSERV", "Q", "q", "X", "W", "L",
		"OperServ", "SaslServ", "Global", "AuthServ", "UWorld",
		// Look-alikes.
		"N1ckServ", "Nick_Serv", "nick-serv", "NickServ_", "NickServ2",
		"[NickServ]", "Q_", "Q`", "Q|", "Q2", "x^", "ChanServ-", "ChanServ99",
		"Chan5erv", "0perServ", "G1obal", "Gl0bal", "Adrnin", "IRC0p",
		// Anything ending in Serv.
		"FooServ", "Serv",
		// Network, staff and extra entries.
		"GhostNet", "Gh0stNet", "Admin", "Admin2", "IRCop", "Oper", "Root",
		"GhostChatBot", "Lindb88", "L1ndb88_",
	}
	for _, n := range reserved {
		if !c.Reserved(n) {
			t.Errorf("%q is not reserved", n)
		}
	}
	allowed := []string{
		"Alice", "Quinn", "Xavier", "R2D2", "QQ", "AdminBob", "Bob[away]",
		"Ghost", "Operator_Mike", "Ninja", "Observe", "Lin", "Server1x",
	}
	for _, n := range allowed {
		if c.Reserved(n) {
			t.Errorf("%q is reserved (skeleton %q)", n, Skeleton(n))
		}
	}
}

func TestNoBuiltin(t *testing.T) {
	c := New(false, "GhostNet", []string{"Bad*"})
	if c.Reserved("NickServ") || c.Reserved("Q") || c.Reserved("GhostNet") {
		t.Error("builtin rules applied with builtin off")
	}
	if !c.Reserved("Badger") {
		t.Error("extra mask not applied")
	}
}

func TestSkeleton(t *testing.T) {
	for in, want := range map[string]string{
		"N1ckServ":  "nickserv",
		"NickServ":  "nickserv",
		"Chan_5erv": "chanserv",
		"Adrnin":    "admin",
		"Q2":        "q",
		"123":       "",
		"vvhite":    "white",
	} {
		if got := Skeleton(in); got != want {
			t.Errorf("Skeleton(%q) = %q, want %q", in, got, want)
		}
	}
}
