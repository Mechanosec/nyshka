package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// LinkAvatars turns Gravatar hashes found in profiles into proof that an account belongs to an
// email of the check, and drops the raw hashes: alone they tell a reader nothing.
func LinkAvatars(r *Report) {
	var emails []string
	var walk func(x *Report, visit func(*Report))
	walk = func(x *Report, visit func(*Report)) {
		visit(x)
		for i := range x.Deeper {
			walk(&x.Deeper[i], visit)
		}
	}
	walk(r, func(x *Report) {
		if x.Seed.Kind == KindEmail {
			emails = append(emails, strings.ToLower(x.Seed.Value))
		}
		for _, f := range x.Findings {
			if f.Type == "email" {
				emails = append(emails, strings.ToLower(f.Value))
			}
		}
	})
	hashes := map[string]string{}
	for _, e := range emails {
		s, m := sha256.Sum256([]byte(e)), md5.Sum([]byte(e))
		hashes[hex.EncodeToString(s[:])], hashes[hex.EncodeToString(m[:])] = e, e
	}
	var proofs []Finding
	walk(r, func(x *Report) {
		x.Findings = slices.DeleteFunc(x.Findings, func(f Finding) bool {
			if f.Type != "avatar_hash" {
				return false
			}
			if email, ok := hashes[strings.ToLower(f.Value)]; ok && len(f.Evidence) > 0 {
				e := f.Evidence[0]
				proofs = append(proofs, Finding{"owns_email", e.Source + " (" + e.URL + ") належить " + email + ": аватар Gravatar зроблено з цієї пошти",
					Fact, []Evidence{e}})
			}
			return true
		})
	})
	r.Findings = append(proofs, r.Findings...)
}
