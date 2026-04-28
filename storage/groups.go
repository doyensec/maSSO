package storage

// GroupsForUser returns group names for the `groups` scope. It prefers
// `user.Extra["groups"]` (array of strings) when set; otherwise maps IsAdmin
// to the "admin" group for testing IdPs.
func GroupsForUser(u *User) []string {
	if u == nil {
		return nil
	}
	if u.Extra != nil {
		if g, ok := u.Extra["groups"]; ok {
			switch v := g.(type) {
			case []string:
				if len(v) > 0 {
					return v
				}
			case []interface{}:
				var out []string
				for _, x := range v {
					if s, ok := x.(string); ok {
						out = append(out, s)
					}
				}
				if len(out) > 0 {
					return out
				}
			}
		}
	}
	if u.IsAdmin {
		return []string{"admin"}
	}
	return []string{}
}

func scopeListContains(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}
