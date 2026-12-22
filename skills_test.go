package jwtmiddleware

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Agent skills (skills/<feature>/SKILL.md).
//
// A release records the SDK version in every skill through .shiprc. That only
// bumps the files it lists, and only when the stamp equals the last release. A
// skill that is unlisted or stamped with another version would keep a stale
// version without any error, so these tests fail instead.

const skillsShiprcPattern = "library_version: {MAJOR}.{MINOR}.{PATCH}"

var (
	skillFrontmatter = regexp.MustCompile(`(?s)\A---\n(.*?)\n---\n`)
	skillName        = regexp.MustCompile(`(?m)^name: (\S+)$`)
	skillDescription = regexp.MustCompile(`(?m)^description: \S`)
	skillVersion     = regexp.MustCompile(`(?m)^ {2}library_version: (\S+)$`)
)

// lastRelease returns the version in .version without its "v" prefix and any
// prerelease suffix (v3.4.1 and v3.5.0-beta.0 give 3.4.1 and 3.5.0). The
// .shiprc pattern only writes MAJOR.MINOR.PATCH, so that is all a skill holds.
func lastRelease(t *testing.T) string {
	t.Helper()

	raw, err := os.ReadFile(".version")
	require.NoError(t, err)

	version, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(string(raw)), "v"), "-")
	return version
}

// skillNames returns the folders under skills/, one per feature.
func skillNames(t *testing.T) []string {
	t.Helper()

	entries, err := os.ReadDir("skills")
	require.NoError(t, err)

	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	require.NotEmpty(t, names, "skills/ has no skill folders")
	return names
}

func TestSkills_FrontmatterAndVersion(t *testing.T) {
	release := lastRelease(t)

	for _, skill := range skillNames(t) {
		t.Run(skill, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("skills", skill, "SKILL.md"))
			require.NoError(t, err)

			// Windows checkouts convert LF to CRLF (core.autocrlf), which the
			// regexes below do not expect.
			content := strings.ReplaceAll(string(raw), "\r\n", "\n")

			match := skillFrontmatter.FindStringSubmatch(content)
			require.NotNil(t, match, "SKILL.md must start with frontmatter")
			frontmatter := match[1]

			name := skillName.FindStringSubmatch(frontmatter)
			require.NotNil(t, name, "frontmatter has no name")
			assert.Equal(t, skill, name[1], "name must match the folder")

			assert.Regexp(t, skillDescription, frontmatter, "frontmatter has no description")

			version := skillVersion.FindStringSubmatch(frontmatter)
			require.NotNil(t, version, "frontmatter has no metadata.library_version")
			assert.Equal(t, release, version[1], "library_version must equal the last release in .version")
		})
	}
}

func TestSkills_ShiprcBumpsExactlyTheSkillsOnDisk(t *testing.T) {
	raw, err := os.ReadFile(".shiprc")
	require.NoError(t, err)

	var shiprc struct {
		Files map[string][]string `json:"files"`
	}
	require.NoError(t, json.Unmarshal(raw, &shiprc))

	var listed, wrongPattern []string
	for file, patterns := range shiprc.Files {
		if !strings.HasPrefix(file, "skills/") {
			continue
		}
		listed = append(listed, file)

		// A bare [] entry would rewrite every occurrence of the version in a skill.
		if !slices.Equal(patterns, []string{skillsShiprcPattern}) {
			wrongPattern = append(wrongPattern, file)
		}
	}
	slices.Sort(listed)

	var onDisk []string
	for _, skill := range skillNames(t) {
		onDisk = append(onDisk, "skills/"+skill+"/SKILL.md")
	}
	slices.Sort(onDisk)

	assert.Equal(t, onDisk, listed, ".shiprc must list every skill, and only those")
	assert.Empty(t, wrongPattern, "each skill needs exactly the pattern %q", skillsShiprcPattern)
}
