#!/usr/bin/env bash
# Builds the Manual (see .specs/devstack-mcp-server.md, section 11) into
# build/docs/ (not dist/, which goreleaser cleans), with pinned container
# images: Mermaid diagrams to PDF with mermaid-cli, then the Manual to PDF with
# pandoc, LaTeX and Eisvogel.
#
#   docs/build.sh
#
# DOCS_VERSION sets the version printed in the documents (default: git
# describe); DOCS_ENGINE the container engine (default: docker, else podman).
set -euo pipefail

readonly PANDOC_IMAGE="docker.io/pandoc/extra:3.11.0.0-debian@sha256:fa8ccae75418449568f10f1842706aee1885ab24fba54f5aec08516260fc0166"
readonly MERMAID_IMAGE="ghcr.io/mermaid-js/mermaid-cli/mermaid-cli:12.0.0@sha256:fa995339034aae7e5cd4f61482248b7f5c51be355b1a6f6eda11a2bbf8401f5f"
readonly DOCUMENTS=(manual)

declare -A FILE_NAMES=(
	[manual]=manual
)

die() {
	echo "docs: $*" >&2
	exit 1
}

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

engine="${DOCS_ENGINE:-}"
if [[ -z "$engine" ]]; then
	if command -v docker >/dev/null; then engine=docker; elif command -v podman >/dev/null; then engine=podman; else die "neither docker nor podman is installed"; fi
fi
version="${DOCS_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
version="${version#v}"
date="$(date -u +%Y-%m-%d)"

documents=("$@")
[[ ${#documents[@]} -gt 0 ]] || documents=("${DOCUMENTS[@]}")
for d in "${documents[@]}"; do
	[[ -n "${FILE_NAMES[$d]:-}" ]] || die "unknown document $d (one of: ${DOCUMENTS[*]})"
done

out=build/docs work=build/docs/work
rm -rf "$out"
mkdir -p "$work/diagrams"
cat >"$work/fonts.conf" <<'FONTS'
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>
  <dir>/data/docs/common/fonts</dir>
  <cachedir>/tmp/fontconfig</cachedir>
</fontconfig>
FONTS

# run IMAGE ARGS...: runs a container as the current user, with the
# repository mounted as its working directory
run() {
	local image="$1"
	shift
	# HOME: fontconfig and LaTeX need a writable cache for this user
	# FONTCONFIG_FILE: the documents' own faces (docs/common/fonts), for the
	# diagrams, the charts and the PDFs alike
	"$engine" run --rm --user "$(id -u):$(id -g)" --env HOME=/tmp --env LANG=C.UTF-8 --env FONTCONFIG_FILE=/data/$work/fonts.conf \
		--volume "$repo:/data" --workdir /data "$image" "$@"
}

# diagrams: each docs/common/diagrams/NAME.md holds one mermaid block
shopt -s nullglob
for source in docs/common/diagrams/*.md; do
	name="$(basename "$source" .md)"
	awk '/^```mermaid$/ { inside = 1; next } /^```$/ && inside { exit } inside' "$source" >"$work/diagrams/$name.mmd"
	[[ -s "$work/diagrams/$name.mmd" ]] || die "$source has no mermaid block"
	echo "docs: diagram $name"
	run "$MERMAID_IMAGE" --quiet --configFile /data/docs/common/mermaid.json \
		--input "/data/$work/diagrams/$name.mmd" --output "/data/$work/diagrams/$name.pdf" >/dev/null
done

# the front matter, with the version and date
sed -e "s/\\\$version\\\$/$version/g" -e "s/\\\$date\\\$/$date/g" docs/common/front-matter.md >"$work/front-matter.md"

for d in "${documents[@]}"; do
	pdf="$out/devstack-mcp-server-${FILE_NAMES[$d]}-$version.pdf"
	echo "docs: $pdf"
	# a document's own defaults, if any, override the shared ones
	own=()
	if [[ -f "docs/$d/defaults.yaml" ]]; then own=(--defaults "docs/$d/defaults.yaml"); fi
	# shellcheck disable=SC2046 # the chapters, in file order
	run "$PANDOC_IMAGE" \
		--defaults docs/common/defaults.yaml "${own[@]}" \
		--metadata-file "docs/$d/metadata.yaml" \
		--metadata date="Version $version · $date" \
		--variable header-right="Version $version" \
		--output "$pdf" \
		"$work/front-matter.md" $(ls docs/"$d"/[0-9][0-9]-*.md)
done
