package legal

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gemaraproj/go-gemara"
	"github.com/ossf/pvtr-github-repo-scanner/data"
	"github.com/privateerproj/privateer-sdk/config"
	"github.com/stretchr/testify/assert"
)

type FakeGraphqlRepo struct {
	Repository struct {
		LicenseInfo struct {
			Url string
		}
	}
}

func stubGraphqlRepo(licenseUrl string) *data.GraphqlRepoData {
	repo := &data.GraphqlRepoData{}
	repo.Repository.LicenseInfo.Url = licenseUrl
	return repo
}

type treeEntry struct {
	name string
	typ  string
}

// stubGraphqlRepoWithTree builds repo data with a license URL and the given root
// tree entries, mirroring the anonymous entry struct in the GraphQL query.
func stubGraphqlRepoWithTree(licenseUrl string, entries ...treeEntry) *data.GraphqlRepoData {
	repo := stubGraphqlRepo(licenseUrl)
	for _, e := range entries {
		typ := e.typ
		if typ == "" {
			typ = "blob"
		}
		repo.Repository.Object.Tree.Entries = append(
			repo.Repository.Object.Tree.Entries,
			struct {
				Name string
				Type string
				Path string
			}{Name: e.name, Type: typ},
		)
	}
	return repo
}

func TestFoundLicense(t *testing.T) {
	tests := []struct {
		name            string
		payload         data.Payload
		expectedResult  gemara.Result
		expectedMessage string
	}{
		{
			name:            "GitHub identifies the license",
			payload:         data.Payload{GraphqlRepoData: stubGraphqlRepo("https://api.github.com/licenses/mit")},
			expectedResult:  gemara.Passed,
			expectedMessage: "License was found in a well known location via the GitHub API",
		},
		{
			name:            "unclassified LICENSE file in root",
			payload:         data.Payload{GraphqlRepoData: stubGraphqlRepoWithTree("", treeEntry{name: "LICENSE"})},
			expectedResult:  gemara.Passed,
			expectedMessage: `License file "LICENSE" found in the repository root, a well known location; GitHub could not identify the license type`,
		},
		{
			name:            "per-license LICENSE-MIT file in root",
			payload:         data.Payload{GraphqlRepoData: stubGraphqlRepoWithTree("", treeEntry{name: "LICENSE-MIT"})},
			expectedResult:  gemara.Passed,
			expectedMessage: `License file "LICENSE-MIT" found in the repository root, a well known location; GitHub could not identify the license type`,
		},
		{
			name:            "COPYING file in root, case-insensitive",
			payload:         data.Payload{GraphqlRepoData: stubGraphqlRepoWithTree("", treeEntry{name: "copying"})},
			expectedResult:  gemara.Passed,
			expectedMessage: `License file "copying" found in the repository root, a well known location; GitHub could not identify the license type`,
		},
		{
			name:            "a directory named LICENSE is not a license file",
			payload:         data.Payload{GraphqlRepoData: stubGraphqlRepoWithTree("", treeEntry{name: "LICENSE", typ: "tree"})},
			expectedResult:  gemara.Failed,
			expectedMessage: "License was not found in a well known location via the GitHub API",
		},
		{
			name:            "no license anywhere",
			payload:         data.Payload{GraphqlRepoData: stubGraphqlRepoWithTree("", treeEntry{name: "README.md"})},
			expectedResult:  gemara.Failed,
			expectedMessage: "License was not found in a well known location via the GitHub API",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, message, _ := FoundLicense(test.payload)
			assert.Equal(t, test.expectedResult, result)
			assert.Equal(t, test.expectedMessage, message)
		})
	}
}

// withLicenseEndpoint points data.APIBase at a stub license endpoint for the
// duration of the test. statusCode 404 simulates "no license at the ref";
// 200 responds with the given SPDX id and path; anything else is a hard error.
// Requests to /commits/<ref> (the ref-resolvability check) always answer 200,
// i.e. "the ref resolves", unless overridden by refExistsStatus.
func withLicenseEndpoint(t *testing.T, statusCode int, spdxId, path string) {
	withLicenseAndRefEndpoint(t, statusCode, spdxId, path, http.StatusOK)
}

func withLicenseAndRefEndpoint(t *testing.T, licenseStatus int, spdxId, path string, refExistsStatus int) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/commits/") {
			w.WriteHeader(refExistsStatus)
			return
		}
		if licenseStatus != http.StatusOK {
			w.WriteHeader(licenseStatus)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"path": %q, "license": {"spdx_id": %q}}`, path, spdxId)
	}))
	t.Cleanup(server.Close)
	oldAPIBase := data.APIBase
	data.APIBase = server.URL
	t.Cleanup(func() { data.APIBase = oldAPIBase })
}

// restDataWithReleases builds a RestData carrying the given releases and a
// working HTTP client for tag-level license lookups.
func restDataWithReleases(releases ...data.ReleaseData) *data.RestData {
	return &data.RestData{
		Releases:   releases,
		HttpClient: http.DefaultClient,
	}
}

func TestReleasesLicensed(t *testing.T) {
	t.Run("no RestData", func(t *testing.T) {
		result, message, confidence := ReleasesLicensed(data.Payload{})
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, "Release data is unavailable; review the released assets for license coverage", message)
		assert.Equal(t, gemara.Low, confidence)
	})

	t.Run("release fetch failed", func(t *testing.T) {
		payload := data.Payload{
			RestData: &data.RestData{ReleasesError: fmt.Errorf("boom")},
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, "Release data could not be retrieved: boom. Review the released assets for license coverage", message)
		assert.Equal(t, gemara.Low, confidence)
	})

	t.Run("no releases found", func(t *testing.T) {
		payload := data.Payload{RestData: &data.RestData{}}
		result, message, _ := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NotApplicable, result)
		assert.Equal(t, "No releases found", message)
	})

	t.Run("draft releases do not count as published", func(t *testing.T) {
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{TagName: "v1.0.0", Draft: true, PublishedAt: "2026-01-01T00:00:00Z"}),
		}
		result, message, _ := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NotApplicable, result)
		assert.Equal(t, "No releases found", message)
	})

	t.Run("prereleases do not count as published", func(t *testing.T) {
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{TagName: "v1.0.0-rc1", Prerelease: true, PublishedAt: "2026-01-01T00:00:00Z"}),
		}
		result, message, _ := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NotApplicable, result)
		assert.Equal(t, "No releases found", message)
	})

	t.Run("only the most recently published release is considered, regardless of list order", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusOK, "MIT", "LICENSE")
		payload := data.Payload{
			RestData: restDataWithReleases(
				data.ReleaseData{TagName: "v2.0.0-rc1", Prerelease: true, PublishedAt: "2026-03-01T00:00:00Z"},
				data.ReleaseData{TagName: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"},
				data.ReleaseData{TagName: "v1.1.0", PublishedAt: "2026-02-01T00:00:00Z"},
			),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Passed, result)
		assert.Equal(t, `GitHub identifies license MIT at "LICENSE" in the released source code at tag "v1.1.0"; the auto-generated release archives include it`, message)
		assert.Equal(t, gemara.High, confidence)
	})

	t.Run("license identified at the release tag passes regardless of an attached license asset", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusOK, "Apache-2.0", "LICENSE")
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{
				TagName:     "v1.0.0",
				PublishedAt: "2026-01-01T00:00:00Z",
				Assets:      []data.ReleaseAsset{{Name: "LICENSE.txt"}},
			}),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Passed, result)
		assert.Equal(t, `GitHub identifies license Apache-2.0 at "LICENSE" in the released source code at tag "v1.0.0"; the auto-generated release archives include it`, message)
		assert.Equal(t, gemara.High, confidence)
	})

	t.Run("unidentified license at the release tag", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusOK, "NOASSERTION", "COPYING")
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{TagName: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Passed, result)
		assert.Equal(t, `License file "COPYING" is present in the released source code at tag "v1.0.0", but GitHub could not identify the license type`, message)
		assert.Equal(t, gemara.Medium, confidence)
	})

	t.Run("no license at tag, but a license asset is attached needs review", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusNotFound, "", "")
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{
				TagName:     "v1.0.0",
				PublishedAt: "2026-01-01T00:00:00Z",
				Assets: []data.ReleaseAsset{
					{Name: "scanner-linux-amd64.tar.gz"},
					{Name: "LICENSE.txt"},
					{Name: "LICENSE-MIT"},
				},
			}),
			GraphqlRepoData: stubGraphqlRepo("https://api.github.com/licenses/mit"),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, `No license was found in the released source code at tag "v1.0.0", but release "v1.0.0" attaches standalone license file(s) as assets (LICENSE.txt, LICENSE-MIT); manual review is required to confirm they cover the release`, message)
		assert.Equal(t, gemara.Medium, confidence)
	})

	t.Run("release asset name that merely contains 'license-' is not misclassified as a license file", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusNotFound, "", "")
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{
				TagName:     "v1.0.0",
				PublishedAt: "2026-01-01T00:00:00Z",
				Assets:      []data.ReleaseAsset{{Name: "license-checker_1.0_linux_amd64.tar.gz"}},
			}),
			GraphqlRepoData: &data.GraphqlRepoData{},
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Failed, result)
		assert.Equal(t, `No license was found in the released source code at tag "v1.0.0"`, message)
		assert.Equal(t, gemara.Medium, confidence)
	})

	t.Run("license on default branch but missing at the release tag", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusNotFound, "", "")
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{TagName: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: stubGraphqlRepo("https://api.github.com/licenses/mit"),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Failed, result)
		assert.Equal(t, `A license exists on the default branch, but none was found in the released source code at tag "v1.0.0"`, message)
		assert.Equal(t, gemara.Medium, confidence)
	})

	t.Run("no license anywhere at the release tag", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusNotFound, "", "")
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{TagName: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: &data.GraphqlRepoData{},
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Failed, result)
		assert.Equal(t, `No license was found in the released source code at tag "v1.0.0"`, message)
		assert.Equal(t, gemara.Medium, confidence)
	})

	t.Run("tag no longer resolves to a commit needs review, not Failed", func(t *testing.T) {
		withLicenseAndRefEndpoint(t, http.StatusNotFound, "", "", http.StatusNotFound)
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{TagName: "deleted-tag", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: &data.GraphqlRepoData{},
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, `Tag "deleted-tag" no longer resolves to a commit, so its released source code could not be checked directly; manual review is required`, message)
		assert.Equal(t, gemara.Low, confidence)
	})

	t.Run("rate limited tag lookup needs review, does not fall back to default-branch evidence", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusForbidden, "", "")
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{TagName: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: stubGraphqlRepo("https://api.github.com/licenses/mit"),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, `Could not check the released source code at tag "v1.0.0" for a license: the request was denied (rate limited or insufficient permission). Review the released assets for license coverage`, message)
		assert.Equal(t, gemara.Low, confidence)
	})

	t.Run("generic tag lookup failure needs review, does not fall back to default-branch evidence", func(t *testing.T) {
		// Regression guard: a tag-level lookup failure must never fall
		// through to a Passed verdict on (potentially stale) default-branch
		// evidence, whether the failure is a 403 or anything else — #70
		// exists to catch exactly the case where HEAD still looks licensed
		// but the tag does not.
		withLicenseEndpoint(t, http.StatusInternalServerError, "", "")
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{TagName: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: stubGraphqlRepo("https://api.github.com/licenses/mit"),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, `Could not check the released source code at tag "v1.0.0" for a license: the request could not be completed. Review the released assets for license coverage`, message)
		assert.Equal(t, gemara.Low, confidence)
	})

	t.Run("generic tag lookup failure with an attached license asset still needs review, not a corroborated pass", func(t *testing.T) {
		withLicenseEndpoint(t, http.StatusInternalServerError, "", "")
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{
				TagName:     "v1.0.0",
				PublishedAt: "2026-01-01T00:00:00Z",
				Assets:      []data.ReleaseAsset{{Name: "LICENSE.txt"}},
			}),
			GraphqlRepoData: &data.GraphqlRepoData{},
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, `Could not check the released source code at tag "v1.0.0" for a license (the request could not be completed); release "v1.0.0" attaches standalone license file(s) as assets (LICENSE.txt), but that could not be confirmed either, so manual review is required`, message)
		assert.Equal(t, gemara.Low, confidence)
	})

	t.Run("release without a tag name falls back to default-branch license", func(t *testing.T) {
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{Name: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: stubGraphqlRepo("https://api.github.com/licenses/mit"),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Passed, result)
		assert.Equal(t, "A license was found on the default branch; the released source code could not be checked directly, so this is default-branch evidence only", message)
		assert.Equal(t, gemara.Medium, confidence)
	})

	t.Run("release without a tag name falls back to unclassified root license file", func(t *testing.T) {
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{Name: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: stubGraphqlRepoWithTree("", treeEntry{name: "LICENSE"}),
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Passed, result)
		assert.Equal(t, `License file "LICENSE" found in the repository root; the released source code could not be checked directly, so this is default-branch evidence only`, message)
		assert.Equal(t, gemara.Low, confidence)
	})

	t.Run("release without a tag name and no license evidence anywhere fails", func(t *testing.T) {
		payload := data.Payload{
			RestData:        restDataWithReleases(data.ReleaseData{Name: "v1.0.0", PublishedAt: "2026-01-01T00:00:00Z"}),
			GraphqlRepoData: &data.GraphqlRepoData{},
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.Failed, result)
		assert.Equal(t, "License was not found in a well known location via the GitHub API", message)
		assert.Equal(t, gemara.Medium, confidence)
	})

	t.Run("release without a tag name but with an attached license asset needs review", func(t *testing.T) {
		payload := data.Payload{
			RestData: restDataWithReleases(data.ReleaseData{
				Name:        "v1.0.0",
				PublishedAt: "2026-01-01T00:00:00Z",
				Assets:      []data.ReleaseAsset{{Name: "LICENSE.txt"}},
			}),
			GraphqlRepoData: &data.GraphqlRepoData{},
		}
		result, message, confidence := ReleasesLicensed(payload)
		assert.Equal(t, gemara.NeedsReview, result)
		assert.Equal(t, `Release "v1.0.0" attaches standalone license file(s) as release assets (LICENSE.txt); the released source code could not be checked directly to confirm they match, so manual review is required`, message)
		assert.Equal(t, gemara.Medium, confidence)
	})
}

func TestGetLicenseList(t *testing.T) {
	tests := []struct {
		name          string
		mockResponse  string
		mockError     error
		expectedError string
		expectEmpty   bool
	}{
		{
			name:          "Successful Fetch and Parse",
			mockResponse:  `{"licenses": [{"licenseId": "MIT", "isOsiApproved": true, "isFsfLibre": true}]}`,
			mockError:     nil,
			expectedError: "",
			expectEmpty:   false,
		},
		{
			name:          "Fetch Error",
			mockResponse:  "",
			mockError:     fmt.Errorf("fetch error"),
			expectedError: "Failed to fetch good license data: fetch error",
			expectEmpty:   true,
		},
		{
			name:          "Parse Error",
			mockResponse:  "invalid json",
			mockError:     nil,
			expectedError: "Failed to unmarshal good license data: invalid character 'i' looking for beginning of value",
			expectEmpty:   true,
		},
		{
			name:          "Empty License List",
			mockResponse:  `{"licenses": []}`,
			mockError:     nil,
			expectedError: "Good license data was unexpectedly empty",
			expectEmpty:   true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mockMakeApiCall := func(endpoint string, isGithub bool) ([]byte, error) {
				if test.mockError != nil {
					return nil, test.mockError
				}
				return []byte(test.mockResponse), nil
			}

			payload := data.Payload{}
			licenses, errString := getLicenseList(payload, mockMakeApiCall)

			assert.Equal(t, test.expectedError, errString)
			if test.expectEmpty {
				assert.Empty(t, licenses.Licenses)
			} else {
				assert.NotEmpty(t, licenses.Licenses)
			}
		})
	}
}

func TestSplitSpdxExpression(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:     "Single license",
			input:    "MIT",
			expected: []string{"MIT"},
		},
		{
			name:     "Simple AND",
			input:    "MIT AND Apache-2.0",
			expected: []string{"MIT", "Apache-2.0"},
		},
		{
			name:     "Simple OR",
			input:    "MIT OR GPL-3.0",
			expected: []string{"MIT", "GPL-3.0"},
		},
		{
			name:     "Multiple AND",
			input:    "MIT AND Apache-2.0 AND BSD-3-Clause",
			expected: []string{"MIT", "Apache-2.0", "BSD-3-Clause"},
		},
		{
			name:     "Mixed AND and OR",
			input:    "MIT AND Apache-2.0 OR GPL-3.0",
			expected: []string{"MIT", "Apache-2.0", "GPL-3.0"},
		},
		{
			name:     "Empty string",
			input:    "",
			expected: []string{""},
		},
		{
			name:     "WITH exception suffix",
			input:    "Apache-2.0 WITH LLVM-exception",
			expected: []string{"Apache-2.0"},
		},
		{
			name:     "WITH exception inside grouped OR",
			input:    "(GPL-2.0 WITH Classpath-exception-2.0) OR MIT",
			expected: []string{"GPL-2.0", "MIT"},
		},
		{
			name:     "Deprecated + suffix",
			input:    "GPL-2.0+",
			expected: []string{"GPL-2.0"},
		},
		{
			name:     "Parentheses grouping",
			input:    "(MIT OR Apache-2.0)",
			expected: []string{"MIT", "Apache-2.0"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := splitSpdxExpression(test.input)
			assert.Equal(t, test.expected, result)
		})
	}
}

func TestGoodLicense(t *testing.T) {
	tests := []struct {
		name            string
		payload         data.Payload
		apiResponse     []byte
		apiError        error
		expectedResult  gemara.Result
		expectedMessage string
	}{
		{
			name: "No license identifiers found",
			payload: data.Payload{
				GraphqlRepoData: &data.GraphqlRepoData{},
				Config:          &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "License SPDX identifier was not found in Security Insights data or via GitHub API",
		},
		{
			name: "OSI approved license (MIT)",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "MIT"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Passed,
			expectedMessage: "All license found are OSI or FSF approved",
		},
		{
			name: "Non-approved license",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "BadLicense"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"BadLicense","isOsiApproved":false,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These licenses are not OSI or FSF approved: BadLicense",
		},
		{
			name: "Multiple licenses with mixed approval",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "MIT AND BadLicense"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false},{"licenseId":"BadLicense","isOsiApproved":false,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These licenses are not OSI or FSF approved: BadLicense",
		},
		{
			name: "Unknown license ID",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "UnknownLicense"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These identifiers are not on the SPDX License List: UnknownLicense. Use the listed SPDX identifier if the license has one",
		},
		{
			name: "Unlisted SPDX identifier reported separately from unapproved license",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "MIT AND Community Specification License 1.0"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false},{"licenseId":"BadLicense","isOsiApproved":false,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These identifiers are not on the SPDX License List: Community Specification License 1.0. Use the listed SPDX identifier if the license has one",
		},
		{
			name: "LicenseRef custom identifier not on the SPDX License List",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "LicenseRef-Acme"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These identifiers are not on the SPDX License List: LicenseRef-Acme. Use the listed SPDX identifier if the license has one",
		},
		{
			name: "Lowercase SPDX identifier does not match the list",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "mit"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These identifiers are not on the SPDX License List: mit. Use the listed SPDX identifier if the license has one",
		},
		{
			name: "Mix of unlisted SPDX identifier and unapproved license",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "BadLicense AND UnknownLicense"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"BadLicense","isOsiApproved":false,"isFsfLibre":false},{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These identifiers are not on the SPDX License List: UnknownLicense. Use the listed SPDX identifier if the license has one; These licenses are not OSI or FSF approved: BadLicense",
		},
		{
			name: "Deprecated but OSI and FSF approved license (AGPL-3.0)",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "AGPL-3.0"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"AGPL-3.0","isOsiApproved":true,"isFsfLibre":true,"isDeprecatedLicenseId":true}]}`),
			apiError:        nil,
			expectedResult:  gemara.Passed,
			expectedMessage: "All licenses found are OSI or FSF approved. Note: the following SPDX IDs are deprecated and should be migrated to their -only/-or-later form: AGPL-3.0",
		},
		{
			name: "Mix of deprecated-approved and non-deprecated approved licenses",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "MIT AND AGPL-3.0"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false},{"licenseId":"AGPL-3.0","isOsiApproved":true,"isFsfLibre":true,"isDeprecatedLicenseId":true}]}`),
			apiError:        nil,
			expectedResult:  gemara.Passed,
			expectedMessage: "All licenses found are OSI or FSF approved. Note: the following SPDX IDs are deprecated and should be migrated to their -only/-or-later form: AGPL-3.0",
		},
		{
			name: "Mix of deprecated-approved and non-approved licenses",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "AGPL-3.0 AND BadLicense"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"AGPL-3.0","isOsiApproved":true,"isFsfLibre":true,"isDeprecatedLicenseId":true},{"licenseId":"BadLicense","isOsiApproved":false,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These licenses are not OSI or FSF approved: BadLicense",
		},
		{
			name: "NOASSERTION with a license file present needs review",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepoWithTree("", treeEntry{name: "LICENSE"})
					repo.Repository.LicenseInfo.SpdxId = "NOASSERTION"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.NeedsReview,
			expectedMessage: `License file "LICENSE" is present but its SPDX identity could not be determined; manual review is required to confirm OSI or FSF approval`,
		},
		{
			name: "NOASSERTION with no license file fails",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "NOASSERTION"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "License SPDX identifier was not found in Security Insights data or via GitHub API",
		},
		{
			name: "No SPDX id but a license file present needs review",
			payload: data.Payload{
				GraphqlRepoData: stubGraphqlRepoWithTree("", treeEntry{name: "COPYING"}),
				Config:          &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"MIT","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.NeedsReview,
			expectedMessage: `License file "COPYING" is present but its SPDX identity could not be determined; manual review is required to confirm OSI or FSF approval`,
		},
		{
			name: "Deprecated and non-approved license fails",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "DeprecatedBadLicense"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"DeprecatedBadLicense","isOsiApproved":false,"isFsfLibre":false,"isDeprecatedLicenseId":true}]}`),
			apiError:        nil,
			expectedResult:  gemara.Failed,
			expectedMessage: "These licenses are not OSI or FSF approved: DeprecatedBadLicense",
		},
		{
			name: "OSI approved license with WITH exception clause (Kokkos pattern)",
			payload: data.Payload{
				GraphqlRepoData: func() *data.GraphqlRepoData {
					repo := stubGraphqlRepo("")
					repo.Repository.LicenseInfo.SpdxId = "Apache-2.0 WITH LLVM-exception"
					return repo
				}(),
				Config: &config.Config{},
			},
			apiResponse:     []byte(`{"licenses":[{"licenseId":"Apache-2.0","isOsiApproved":true,"isFsfLibre":false}]}`),
			apiError:        nil,
			expectedResult:  gemara.Passed,
			expectedMessage: "All license found are OSI or FSF approved",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := data.NewPayloadWithHTTPMock(test.payload, test.apiResponse, 200, test.apiError)
			test.payload = data

			result, message, _ := GoodLicense(test.payload)
			assert.Equal(t, test.expectedResult, result)
			assert.Equal(t, test.expectedMessage, message)
		})
	}
}
