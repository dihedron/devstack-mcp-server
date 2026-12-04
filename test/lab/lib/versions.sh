# shellcheck shell=bash
# Resolution of the versions the lab uses, and verification of downloads.

# resolve_devstack_branch: LAB_DEVSTACK_BRANCH, or DevStack's most recent
# stable/YYYY.N branch.
resolve_devstack_branch() {
	if [[ -n "$LAB_DEVSTACK_BRANCH" ]]; then
		echo "$LAB_DEVSTACK_BRANCH"
		return
	fi
	local branch
	branch="$(git ls-remote --heads https://opendev.org/openstack/devstack 'refs/heads/stable/*' |
		awk '{ sub("refs/heads/", "", $2); print $2 }' |
		grep -E '^stable/[0-9]{4}\.[0-9]+$' | sort -V | tail -n1)"
	[[ -n "$branch" ]] || die "cannot list DevStack's stable branches"
	echo "$branch"
}

# published_sha256 URL: the SHA-256 of URL from the checksum file published
# next to it (SHA256SUMS or CHECKSUM, in GNU or BSD format), if any.
published_sha256() {
	local dir="${1%/*}" file="${1##*/}" list name
	for list in SHA256SUMS CHECKSUM; do
		curl -fsSL "$dir/$list" 2>/dev/null | awk -v f="$file" '
			$2 == f || $2 == "*" f { print $1; found = 1; exit }
			$1 == "SHA256" && $2 == "(" f ")" && $3 == "=" { print $4; found = 1; exit }
			END { exit !found }' && return 0
	done
	return 1
}

# fetch URL SHA256: downloads URL into the cache unless already there with
# that checksum, and prints the cached path. Fails on a checksum mismatch.
fetch() {
	local url="$1" sha="$2" path
	path="$LAB_CACHE_DIR/downloads/${url##*/}"
	mkdir -p "${path%/*}"
	if [[ -f "$path" ]] && echo "$sha  $path" | sha256sum -c --quiet >/dev/null 2>&1; then
		echo "$path"
		return
	fi
	info "downloading $url" >&2
	curl -fL --progress-bar -o "$path.part" "$url" >&2 || die "cannot download $url"
	echo "$sha  $path.part" | sha256sum -c --quiet >/dev/null 2>&1 || {
		rm -f "$path.part"
		die "checksum mismatch for $url (expected $sha)"
	}
	mv "$path.part" "$path"
	echo "$path"
}
