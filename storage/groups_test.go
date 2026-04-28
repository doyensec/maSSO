package storage

import "testing"

func TestGroupsForUser_Extra(t *testing.T) {
	t.Parallel()
	u := &User{
		Extra: map[string]interface{}{"groups": []interface{}{"a", "b"}},
	}
	g := GroupsForUser(u)
	if len(g) != 2 || g[0] != "a" {
		t.Fatalf("%v", g)
	}
}

func TestGroupsForUser_AdminDefault(t *testing.T) {
	t.Parallel()
	g := GroupsForUser(&User{IsAdmin: true})
	if len(g) != 1 || g[0] != "admin" {
		t.Fatalf("%v", g)
	}
}
