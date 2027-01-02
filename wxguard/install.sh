#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
prefix=${1:-"$HOME/.local/lib/wxguard"}
prefix=${prefix%/}
[[ "$prefix" = /* && "$prefix" != *"'"* && "$prefix" != *$'\n'* ]] || exit 2
if (( EUID == 0 )); then
    [[ ${1-} == /opt/wxguard ]] || { echo "Use sudo ./install.sh /opt/wxguard" >&2; exit 2; }
    PATH=/usr/bin:/bin
fi
umask 022
/usr/bin/python3 -IS -c 'import sys; assert sys.version_info >= (3, 9)'

action=Installed
if [[ -e "$prefix" || -L "$prefix" ]]; then
    for dir in "$prefix" "$prefix"/{bin,real,policy}; do
        if [[ ! -d "$dir" || -L "$dir" || ! -O "$dir" ]]; then
            echo "Cannot update: expected an owned wxguard directory at $dir" >&2
            exit 2
        fi
    done
    if [[ ! -f "$prefix/guard.py" || ! -f "$prefix/bin/wxguard" ]]; then
        echo "Refusing to update an unrecognized installation at $prefix" >&2
        exit 2
    fi
    action=Updated
else
    mkdir -p "$prefix"/{bin,real,policy}
fi

# Create missing stores only. Preserve policy contents, permissions and timestamps.
mkdir -p "$prefix/policy/minisign_keys"
for store in allowed_files.txt allowed_inline.txt allowed_domains.txt rules.json; do
    file="$prefix/policy/$store"
    [[ -e "$file" || -L "$file" ]] && continue
    (
        set -C
        if (( EUID != 0 )) && [[ "$store" != allowed_domains.txt ]]; then
            umask 077
        fi
        if [[ "$store" == rules.json ]]; then
            printf '[]\n' > "$file"
        else
            : > "$file"
        fi
    )
done

# Stage generated files on the same filesystem so an active wrapper never
# sees a truncated script. Replace files individually, never follow bin links.
stage=$(mktemp -d "$prefix/.install.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/bin"
install -m 644 guard.py wxcontext.py wxgit.py "$stage/"
launcher() {
    printf "#!/bin/sh\nexec /usr/bin/python3 -IS '%s/guard.py' %s \"\$@\"\n" "$prefix" "$1" > "$2"
    chmod 755 "$2"
}
for name in curl wget bash sh zsh fish python python3 lua node perl minisign gpgv; do
    link="$prefix/real/$name"
    if [[ -L "$link" ]]; then
        [[ -x "$link" ]] || echo "Warning: broken tool link $link (preserved)" >&2
    elif [[ -e "$link" ]]; then
        echo "Expected a symlink at $link" >&2
        exit 2
    else
        # An update may run with our own wrappers first on PATH.
        while IFS= read -r tool; do
            [[ "$tool" = /* && ! "$tool" -ef "$prefix/bin/$name" ]] || continue
            ln -s "$tool" "$link"
            break
        done < <(type -aP "$name" 2>/dev/null || true)
        [[ -L "$link" ]] || continue
    fi
    case "$name" in
        minisign|gpgv) continue ;;
    esac
    launcher "exec $name" "$stage/bin/$name"
done
launcher "" "$stage/bin/wxguard"
launcher "exec source" "$stage/check-source"
printf "_wx_check='%s/check-source'\n" "$prefix" > "$stage/hooks.sh"
cat hooks.sh >> "$stage/hooks.sh"
for file in "$stage"/{wxcontext.py,wxgit.py,guard.py,hooks.sh,check-source} "$stage"/bin/*; do
    dest="$prefix/${file#"$stage/"}"
    [[ ! -d "$dest" ]] || { echo "Unexpected directory at $dest" >&2; exit 2; }
    mv -f "$file" "$dest"
done
printf '%s wxguard in %s. Run "%s/bin/wxguard" doctor to inspect it.\n' "$action" "$prefix" "$prefix"
