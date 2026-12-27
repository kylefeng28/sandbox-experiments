# Bash and Zsh. Resolve once and source the reviewed bytes in this shell.
_wx_source() {
    local _wx_path=${1-} _wx_rest=$PATH: _wx_dir _wx_tmp _wx_status
    [[ -n $_wx_path ]] || return 126
    shift
    if [[ $_wx_path != */* ]]; then
        while [[ -n $_wx_rest ]]; do
            _wx_dir=${_wx_rest%%:*}
            _wx_rest=${_wx_rest#*:}
            if [[ -f ${_wx_dir:-.}/$_wx_path ]]; then
                _wx_path=${_wx_dir:-.}/$_wx_path
                break
            fi
        done
        [[ $_wx_path == */* ]] || _wx_path=./$_wx_path
    fi
    _wx_tmp=$(/usr/bin/mktemp /tmp/wxguard.XXXXXXXX) || return 126
    _wx_status=126
    if "$_wx_check" "$_wx_path" > "$_wx_tmp"; then
        builtin source "$_wx_tmp" "$@" && _wx_status=0 || _wx_status=$?
    fi
    /bin/rm -f -- "$_wx_tmp"
    return "$_wx_status"
}
function source { _wx_source "$@"; }
function . { _wx_source "$@"; }
