#!/bin/sh
# SYNTHETIC SAMPLE for unpipe testing: an invented older revision of the mise installer.
# Older default install dir (~/bin), mirror downloads, no zstd.
set -eu

#region logging setup
if [ "${MISE_DEBUG-}" = "true" ] || [ "${MISE_DEBUG-}" = "1" ]; then
  debug() {
    echo "$@" >&2
  }
else
  debug() {
    :
  }
fi

if [ "${MISE_QUIET-}" = "1" ] || [ "${MISE_QUIET-}" = "true" ]; then
  info() {
    :
  }
else
  info() {
    echo "$@" >&2
  }
fi

warn() {
  printf '%s\n' "$*" >&2
}

error() {
  echo "$@" >&2
  exit 1
}

unsupported_arch() {
  arch="$1"
  warn "unsupported architecture: $arch"
  warn ""
  warn "mise does not provide prebuilt binaries for this platform."
  warn "If Rust/Cargo is available, install from source with:"
  warn "  cargo install --locked mise"
  exit 1
}
#endregion

#region environment setup
get_os() {
  os="$(uname -s)"
  if [ "$os" = Darwin ]; then
    echo "macos"
  elif [ "$os" = Linux ]; then
    echo "linux"
  else
    error "unsupported OS: $os"
  fi
}

get_arch() {
  musl=""
  if type ldd >/dev/null 2>/dev/null; then
    if [ "${MISE_INSTALL_MUSL-}" = "1" ] || [ "${MISE_INSTALL_MUSL-}" = "true" ]; then
      musl="-musl"
    elif [ "$(uname -o)" = "Android" ]; then
      # Android (Termux) always uses musl
      musl="-musl"
    else
      libc=$(ldd /bin/ls | grep 'musl' | head -1 | cut -d ' ' -f1)
      if [ -n "$libc" ]; then
        musl="-musl"
      fi
    fi
  fi
  arch="$(uname -m)"
  if [ "$arch" = x86_64 ]; then
    echo "x64$musl"
  elif [ "$arch" = aarch64 ] || [ "$arch" = arm64 ]; then
    echo "arm64$musl"
  elif [ "$arch" = armv7l ]; then
    echo "armv7$musl"
  else
    unsupported_arch "$arch"
  fi
}

get_ext() {
  if [ -n "${MISE_INSTALL_EXT:-}" ]; then
    echo "$MISE_INSTALL_EXT"
  elif [ -n "${MISE_VERSION:-}" ] && echo "$MISE_VERSION" | grep -q '^v2024'; then
    # 2024 versions don't have zstd tarballs
    echo "tar.gz"
  elif false; then
    echo "tar.zst"
  else
    echo "tar.gz"
  fi
}

tar_supports_zstd() {
  if ! command -v zstd >/dev/null 2>&1; then
    false
  # tar is bsdtar
  elif tar --version | grep -q 'bsdtar'; then
    true
  # busybox tar reports a "1.3x" version that matches the GNU check below, but it
  # cannot decompress .tar.zst itself. Detect it so we fall back to the zstd pipe
  # (or a .tar.gz download) instead of running `tar -xf` on a zstd tarball.
  elif tar --version 2>&1 | grep -qi 'busybox'; then
    false
  # tar version is >= 1.31
  elif tar --version | grep -q '1\.\(3[1-9]\|[4-9][0-9]\)'; then
    true
  else
    false
  fi
}

shasum_bin() {
  if command -v shasum >/dev/null 2>&1; then
    echo "shasum"
  elif command -v sha256sum >/dev/null 2>&1; then
    echo "sha256sum"
  else
    error "mise install requires shasum or sha256sum but neither is installed. Aborting."
  fi
}

github_release_url() {
  echo "https://mise.jdx.dev/v$1"
}

mirror_release_url() {
  echo "https://mise.jdx.dev/v$1"
}

# Runs "$@" to fetch URL $1, retrying with backoff when $1 is on GitHub.
# GitHub's release CDN sometimes answers a download with the nonstandard status
# 618 ("jwt:expired"). curl -f and wget fail on it, and a new request gets a
# fresh redirect that normally succeeds. Other hosts get one attempt, so a
# release missing from mise.jdx.dev falls back to GitHub without delay.
retry_fetch() {
  retry_url="$1"
  shift
  case "$retry_url" in
  https://github.com/*) retry_attempts=4 ;;
  *) retry_attempts=1 ;;
  esac
  retry_attempt=1
  retry_delay=1
  until "$@"; do
    if [ "$retry_attempt" -ge "$retry_attempts" ]; then
      return 1
    fi
    info "mise: could not download $retry_url, retrying in ${retry_delay}s"
    sleep "$retry_delay"
    retry_attempt=$((retry_attempt + 1))
    retry_delay=$((retry_delay * 2))
  done
}

# Prints the remote file at $1 to stdout. Prints nothing and returns non-zero
# on failure, so a retry's output never follows a failed attempt's partial one.
fetch_text_once() {
  if command -v curl >/dev/null 2>&1; then
    debug ">" curl --compressed -fsSL "$1"
    text="$(curl --compressed -fsSL "$1")" || return 1
  elif command -v wget >/dev/null 2>&1; then
    debug ">" wget -qO - "$1"
    text="$(wget -qO - "$1")" || return 1
  else
    error "mise standalone install specific version requires curl or wget but neither is installed. Aborting."
  fi
  printf '%s\n' "$text"
}

# Prints the remote file at $1 to stdout. Returns non-zero on any failure.
fetch_text() {
  retry_fetch "$1" fetch_text_once "$1"
}

# Reads SHASUMS256.txt lines on stdin and prints the first well-formed SHA-256
# line for exactly file $1 (listed as "$1" or "./$1"). Prints nothing if
# there is none.
select_checksum() {
  awk -v f="$1" '
    NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-f]+$/ {
      name = $2
      sub(/^\*/, "", name)
      if (name == f || name == "./" f) { print $1 "  ./" f; exit }
    }
  '
}

# Prints the line for asset $2 from SHASUMS256.txt in the release directory at
# $1. Prints nothing if the file cannot be fetched or has no valid line for it.
fetch_checksum() {
  # TODO: verify with minisign or gpg if available
  fetch_text "$1/SHASUMS256.txt" | select_checksum "$2" || true
}

get_checksum() {
  version=$1
  os=$2
  arch=$3
  ext=$4
  current_version="v2024.9.5"
  current_version="${current_version#v}"

  # For current version use static checksum otherwise
  # use checksum from releases
  if [ "$version" = "$current_version" ]; then
    checksum_linux_x86_64="5bf34de6347a84b2aece935f76bfc69b15d1e89970f5c8a0bde8b7fa9f4b8229  ./mise-v2024.9.5-linux-x64.tar.gz"
    checksum_linux_x86_64_musl="1b6a757816ca45be09018479574e32ae61e3cd3de2881026311ac083b0144d29  ./mise-v2024.9.5-linux-x64-musl.tar.gz"
    checksum_linux_arm64="ae61d5fb23e277ce811587e8cd70841939272e60598341515437462ecc1c248d  ./mise-v2024.9.5-linux-arm64.tar.gz"
    checksum_linux_arm64_musl="d17d756b5b3cfaa398b30eff5964cc4e88d68fd2668e62deb112052893d6d870  ./mise-v2024.9.5-linux-arm64-musl.tar.gz"
    checksum_linux_armv7="d325fdec1a3a754e2499f101b65dc66fd9a61a95a63e9c71948a4855b9871caa  ./mise-v2024.9.5-linux-armv7.tar.gz"
    checksum_linux_armv7_musl="bb2860b2301d630fac1707157c320e75900fb7a6f4cf5a3520b8bd47357245ae  ./mise-v2024.9.5-linux-armv7-musl.tar.gz"
    checksum_macos_x86_64="c0aa618a50bcf89282647e29c0931248ab7150f8e49464a38e8c363fc5fd84f2  ./mise-v2024.9.5-macos-x64.tar.gz"
    checksum_macos_arm64="8111645d6cd3a5606d6355c1cdeb54eb83de07bb6aed4efeb32a7592987d1126  ./mise-v2024.9.5-macos-arm64.tar.gz"
    checksum_linux_x86_64_zstd="aff2d9214dbf05b610acab7926bbf1a15344e0116a68f24b0a7eb7c88539a821  ./mise-v2024.9.5-linux-x64.tar.zst"
    checksum_linux_x86_64_musl_zstd="bfd33f0c7150887d06bd84aca10bf7fb74407d3f0ec2e717e7251e63a4aab4ff  ./mise-v2024.9.5-linux-x64-musl.tar.zst"
    checksum_linux_arm64_zstd="d7ed8e2921c2ef11816b477632a64d0a516f164e1e4de44e61b0696c3ad0d11a  ./mise-v2024.9.5-linux-arm64.tar.zst"
    checksum_linux_arm64_musl_zstd="c8b675e9234622e94797c10e43a3939474a1990ef4212e2782665bb5928b389d  ./mise-v2024.9.5-linux-arm64-musl.tar.zst"
    checksum_linux_armv7_zstd="da9f08750b152ab3a55bb7cfaf1e8ff141cdc6c7038b1c672655ee414a7c425a  ./mise-v2024.9.5-linux-armv7.tar.zst"
    checksum_linux_armv7_musl_zstd="c1594d71908c015ed61d43fa22e04adb2123a552671b9ae773dedf60a37446f7  ./mise-v2024.9.5-linux-armv7-musl.tar.zst"
    checksum_macos_x86_64_zstd="228d88f2a13a05000a1a11bcb52aa25bf7b84834828a0c66e11b58dca6b02d04  ./mise-v2024.9.5-macos-x64.tar.zst"
    checksum_macos_arm64_zstd="165fccc2346bdcbde7e5336030c84f08b87f3cd1c4ef1bfeb993299d49682e04  ./mise-v2024.9.5-macos-arm64.tar.zst"

    # TODO: refactor this, it's a bit messy
    if [ "$ext" = "tar.zst" ]; then
      if [ "$os" = "linux" ]; then
        if [ "$arch" = "x64" ]; then
          echo "$checksum_linux_x86_64_zstd"
        elif [ "$arch" = "x64-musl" ]; then
          echo "$checksum_linux_x86_64_musl_zstd"
        elif [ "$arch" = "arm64" ]; then
          echo "$checksum_linux_arm64_zstd"
        elif [ "$arch" = "arm64-musl" ]; then
          echo "$checksum_linux_arm64_musl_zstd"
        elif [ "$arch" = "armv7" ]; then
          echo "$checksum_linux_armv7_zstd"
        elif [ "$arch" = "armv7-musl" ]; then
          echo "$checksum_linux_armv7_musl_zstd"
        else
          warn "no checksum for $os-$arch"
        fi
      elif [ "$os" = "macos" ]; then
        if [ "$arch" = "x64" ]; then
          echo "$checksum_macos_x86_64_zstd"
        elif [ "$arch" = "arm64" ]; then
          echo "$checksum_macos_arm64_zstd"
        else
          warn "no checksum for $os-$arch"
        fi
      else
        warn "no checksum for $os-$arch"
      fi
    else
      if [ "$os" = "linux" ]; then
        if [ "$arch" = "x64" ]; then
          echo "$checksum_linux_x86_64"
        elif [ "$arch" = "x64-musl" ]; then
          echo "$checksum_linux_x86_64_musl"
        elif [ "$arch" = "arm64" ]; then
          echo "$checksum_linux_arm64"
        elif [ "$arch" = "arm64-musl" ]; then
          echo "$checksum_linux_arm64_musl"
        elif [ "$arch" = "armv7" ]; then
          echo "$checksum_linux_armv7"
        elif [ "$arch" = "armv7-musl" ]; then
          echo "$checksum_linux_armv7_musl"
        else
          warn "no checksum for $os-$arch"
        fi
      elif [ "$os" = "macos" ]; then
        if [ "$arch" = "x64" ]; then
          echo "$checksum_macos_x86_64"
        elif [ "$arch" = "arm64" ]; then
          echo "$checksum_macos_arm64"
        else
          warn "no checksum for $os-$arch"
        fi
      else
        warn "no checksum for $os-$arch"
      fi
    fi
  else
    # Always verify against GitHub Releases, never the host the archive came
    # from, so a compromised mise.jdx.dev cannot serve a matching archive and
    # checksum. There is deliberately no fallback to mise.jdx.dev here.
    checksum="$(fetch_checksum "$(github_release_url "$version")" "mise-v${version}-${os}-${arch}.${ext}")"
    if [ -z "$checksum" ]; then
      warn "no checksum for mise $version and $os-$arch"
    else
      echo "$checksum"
    fi
  fi
}

#endregion

# Downloads URL $1 to file $2. Returns non-zero if the download fails.
download_file_once() {
  if command -v curl >/dev/null 2>&1; then
    debug ">" curl -#fLo "$2" "$1"
    curl -#fLo "$2" "$1" >&2 || return 1
  else
    if command -v wget >/dev/null 2>&1; then
      debug ">" wget -qO "$2" "$1"
      stderr=$(mktemp)
      if ! wget -O "$2" "$1" >"$stderr" 2>&1; then
        warn "wget failed: $(cat "$stderr")"
        rm -f "$stderr"
        return 1
      fi
      rm "$stderr"
    else
      error "mise standalone install requires curl or wget but neither is installed. Aborting."
    fi
  fi
}

# Downloads $1 into directory $2 and prints the path of the downloaded file.
# Returns non-zero if the download fails.
download_file() {
  url="$1"
  download_dir="$2"
  filename="$(basename "$url")"
  file="$download_dir/$filename"

  retry_fetch "$url" download_file_once "$url" "$file" || return 1
  echo "$file"
}

# Prints the version of an installed mise binary (the first field of
# `mise version`, e.g. "2025.6.0"), with any leading "v" stripped. Prints
# nothing if the binary is missing or fails to report a version.
installed_mise_version() {
  bin="$1"
  if [ -x "$bin" ]; then
    installed_version="$("$bin" version 2>/dev/null | head -n1 | cut -d' ' -f1)"
    echo "${installed_version#v}"
  fi
}

# Keep bootstrap dependencies to POSIX sh/awk and curl or wget. The native CLI
# additionally supports calendar durations and absolute cutoff dates.
release_age_cutoff() {
  awk -v age="$1" -v now="$(date +%s)" 'BEGIN {
    if (age !~ /^[0-9]+[smhdw]$/) exit 1
    unit = substr(age, length(age)); value = substr(age, 1, length(age)-1)
    seconds = (unit == "s" ? 1 : unit == "m" ? 60 : unit == "h" ? 3600 : unit == "d" ? 86400 : 604800)
    printf "%.0f\n", now - value * seconds
  }'
}

select_release() {
  awk -v cutoff="$1" '
    NF != 2 || $1 !~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ || $2 !~ /^[0-9]+$/ { invalid = 1; next }
    $2 <= cutoff {
      split(substr($1, 2), v, ".")
      if (!selected || v[1]+0 > year || (v[1]+0 == year && v[2]+0 > month) || (v[1]+0 == year && v[2]+0 == month && v[3]+0 > patch)) {
        selected = substr($1, 2); year = v[1]+0; month = v[2]+0; patch = v[3]+0
      }
    }
    END { if (invalid || !selected) exit 1; print selected }
  '
}

resolve_release() {
  if [ -n "${MISE_VERSION:-}" ]; then
    printf '%s\n' "${MISE_VERSION#v}"
    return
  fi
  age="${MISE_SELF_UPDATE_MINIMUM_RELEASE_AGE-${MISE_MINIMUM_RELEASE_AGE-24h}}"
  cutoff=$(release_age_cutoff "$age") || error "invalid minimum release age: $age (use an integer with s, m, h, d, or w)"
  if command -v curl >/dev/null 2>&1; then
    index=$(curl -fsSL https://mise.jdx.dev/releases.tsv) || error "could not fetch mise release index"
  elif command -v wget >/dev/null 2>&1; then
    index=$(wget -qO- https://mise.jdx.dev/releases.tsv) || error "could not fetch mise release index"
  else
    error "mise install requires curl or wget"
  fi
  selected=$(printf '%s\n' "$index" | select_release "$cutoff") || error "no eligible mise release or invalid release index; lower MISE_SELF_UPDATE_MINIMUM_RELEASE_AGE or set MISE_VERSION"
  info "mise: selected $selected (minimum release age: $age)"
  printf '%s\n' "$selected"
}

install_mise() {
  version="$(resolve_release)"
  version="${version#v}"
  current_version="v2024.9.5"
  current_version="${current_version#v}"
  os="${MISE_INSTALL_OS:-$(get_os)}"
  arch="${MISE_INSTALL_ARCH:-$(get_arch)}"
  ext="${MISE_INSTALL_EXT:-$(get_ext)}"
  install_path="${MISE_INSTALL_PATH:-$HOME/bin/mise}"
  install_dir="$(dirname "$install_path")"
  install_from_github="${MISE_INSTALL_FROM_GITHUB:-}"

  # Keep a newer manually installed release when resolving an unpinned install.
  if [ -z "${MISE_VERSION:-}" ] && [ -x "$install_path" ]; then
    existing_version="$(installed_mise_version "$install_path")"
    [ -n "$existing_version" ] || error "cannot compare installed mise version; set MISE_VERSION explicitly"
    if [ -n "$existing_version" ]; then
      compare_version="${existing_version%-DEBUG}"
      newest=$(printf 'v%s 0\nv%s 0\n' "$compare_version" "$version" | select_release 0) || error "cannot compare installed mise version; set MISE_VERSION explicitly"
      if [ "$newest" = "$compare_version" ]; then
        info "mise: $install_path is already at $existing_version, keeping installed version"
        return 0
      fi
    fi
  fi

  # Opt-in: skip the download/install if the binary already at the install
  # path matches the requested version. Only the install path is checked (not
  # the wider PATH) so that skipping never leaves install_path missing.
  skip_if_exists="${MISE_INSTALL_SKIP_IF_EXISTS-}"
  if [ "$skip_if_exists" = "1" ] || [ "$skip_if_exists" = "true" ]; then
    if [ -x "$install_path" ]; then
      existing_version="$(installed_mise_version "$install_path")"
      if [ -n "$existing_version" ] && [ "$existing_version" = "$version" ]; then
        info "mise: $install_path is already at version $version, skipping install"
        return 0
      fi
    fi
  fi
  # Download from mise.jdx.dev first and fall back to GitHub Releases when that
  # fails, for example because mise.jdx.dev no longer hosts an older release.
  # The checksum never comes from mise.jdx.dev: it is embedded in this script
  # for the built-in version and read from GitHub Releases for any other.
  asset="mise-v${version}-${os}-${arch}.${ext}"
  github_url="$(github_release_url "$version")/$asset"
  if [ "$install_from_github" = "1" ] || [ "$install_from_github" = "true" ]; then
    tarball_url="$github_url"
    fallback_url=""
  elif [ "$version" = "$current_version" ] && [ -n "${MISE_TARBALL_URL-}" ]; then
    tarball_url="$MISE_TARBALL_URL"
    fallback_url=""
  else
    tarball_url="$(mirror_release_url "$version")/$asset"
    fallback_url="$github_url"
  fi

  info "mise: installing mise..."
  download_dir="$(mktemp -d)"
  if ! cache_file=$(download_file "$tarball_url" "$download_dir"); then
    [ -n "$fallback_url" ] || error "mise: failed to download $tarball_url"
    info "mise: could not download from mise.jdx.dev, trying GitHub Releases"
    cache_file=$(download_file "$fallback_url" "$download_dir") || error "mise: failed to download $fallback_url"
  fi
  debug "mise-setup: tarball=$cache_file"

  debug "validating checksum"
  # Never extract an archive without a checksum for exactly that file: an empty
  # or unrelated line must not reach `shasum -c`, whose handling of it varies.
  cache_name="$(basename "$cache_file")"
  checksum="$(get_checksum "$version" "$os" "$arch" "$ext" | select_checksum "$cache_name")"
  [ -n "$checksum" ] || error "mise: no checksum found for $cache_name, refusing to install it unverified"
  cd "$(dirname "$cache_file")"
  printf '%s\n' "$checksum" | "$(shasum_bin)" -c >/dev/null || error "mise: checksum mismatch for $cache_name"

  # extract tarball
  if [ -d "$install_path" ]; then
    error "MISE_INSTALL_PATH '$install_path' is a directory. Please set it to a file path, e.g. '$install_path/mise'."
  fi
  mkdir -p "$install_dir"
  rm -f "$install_path"
  extract_dir="$(mktemp -d)"
  cd "$extract_dir"
  if [ "$ext" = "tar.zst" ] && ! tar_supports_zstd; then
    zstd -d -c "$cache_file" | tar --no-same-owner -xf -
  else
    tar --no-same-owner -xf "$cache_file"
  fi
  if [ "$(id -u)" = "0" ]; then
    chown 0:0 mise/bin/mise
    chmod 755 mise/bin/mise
  fi
  mv mise/bin/mise "$install_path"

  # cleanup
  cd / # Move out of $extract_dir before removing it
  rm -rf "$download_dir"
  rm -rf "$extract_dir"

  info "mise: installed successfully to $install_path"
}

after_finish_help() {
  case "${SHELL:-}" in
  */zsh)
    info "mise: run the following to activate mise in your shell:"
    info "echo \"eval \\\"\\\$($install_path activate zsh)\\\"\" >> \"${ZDOTDIR-$HOME}/.zshrc\""
    info ""
    info "mise: run \`mise doctor\` to verify this is set up correctly"
    ;;
  */bash)
    info "mise: run the following to activate mise in your shell:"
    info "echo \"eval \\\"\\\$($install_path activate bash)\\\"\" >> ~/.bashrc"
    info ""
    info "mise: run \`mise doctor\` to verify this is set up correctly"
    ;;
  */fish)
    info "mise: run the following to activate mise in your shell:"
    info "echo \"$install_path activate fish | source\" >> ~/.config/fish/config.fish"
    info ""
    info "mise: run \`mise doctor\` to verify this is set up correctly"
    ;;
  *)
    info "mise: run \`$install_path --help\` to get started"
    ;;
  esac
}

install_mise
if [ "${MISE_INSTALL_HELP-}" != 0 ]; then
  after_finish_help
fi
