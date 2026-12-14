package server

import "testing"

func TestFrontmatterPhase(t *testing.T) {
	cases := []struct{ name, doc, want string }{
		{"plain", "---\nname: x\ndescription: d\n---\nbody", ""},
		{"quoted", "---\nphase: \"assess→exploit\"\nname: x\n---\n", "assess→exploit"},
		{"unquoted", "---\nname: x\nphase: recon\n---\n", "recon"},
		{"single quoted", "---\nphase: 'exploit'\n---\n", "exploit"},
		{"no frontmatter", "# title\nphase: recon\n", ""},
		{"unterminated", "---\nphase: recon\n", ""},
		{"phase in body not frontmatter", "---\nname: x\n---\nphase: recon\n", ""},
	}
	for _, c := range cases {
		if got := frontmatterPhase(c.doc); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}
