package release

import (
	"errors"
	"regexp"
)

// Source is the repository and commit a release was built from.
type Source struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
}

// ManifestRef names a document by its https URL and the tagged SHA-256 of its bytes.
type ManifestRef struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

var (
	// The spec schemas' patterns. Go's \s is ASCII; [\s\v\p{Z}\x{feff}] is the \s of ECMA-262 regexps.
	semanticVersion = regexp.MustCompile(`^v?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-(?:(?:0|[1-9][0-9]*)|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:(?:0|[1-9][0-9]*)|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	repoPath        = regexp.MustCompile(`^[^\s\v\p{Z}\x{feff}/]+(?:/[^\s\v\p{Z}\x{feff}/]+)+$`)
	commitHash      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	httpsURL        = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\s\v\p{Z}\x{feff}\\]*)?$`)
	taggedSHA256    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func (s Source) validate() error {
	return errors.Join(
		require(repoPath.MatchString(s.Repo), "source.repo must be two or more /-separated segments without whitespace"),
		require(commitHash.MatchString(s.Commit), "source.commit must be 40 lowercase hex digits"),
	)
}

func (r ManifestRef) validate(field string) error {
	return errors.Join(
		require(httpsURL.MatchString(r.URL), field+".url must be an https URL"),
		require(taggedSHA256.MatchString(r.SHA256), field+".sha256 must be a tagged SHA-256"),
	)
}

func require(ok bool, problem string) error {
	if ok {
		return nil
	}
	return errors.New(problem)
}
