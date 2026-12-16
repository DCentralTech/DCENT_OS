# SPDX-License-Identifier: GPL-3.0-only
# The native WP-33 producer supplies an independent public input at a stable
# path. Include its contents in the task signature even when that path is reused.
DCENT_NANO3S_AUP_PROFILE ?= "lab"
DCENT_NANO3S_AUP_PUBLIC ?= ""
python __anonymous() {
    profile = d.getVar("DCENT_NANO3S_AUP_PROFILE")
    public = d.getVar("DCENT_NANO3S_AUP_PUBLIC")
    if profile not in ("lab", "production"):
        bb.fatal("unknown Nano 3S AUP signing profile")
    if profile == "production" and not public:
        bb.fatal("production Nano 3S requires a public verifier")
    if public:
        if not os.path.isabs(public) or not os.path.isfile(public):
            bb.fatal("Nano 3S AUP public verifier is unavailable")
        d.appendVarFlag("do_configure", "file-checksums", " " + public + ":True")
        d.appendVar("EXTRA_OECMAKE", " -DAUP_VERIFY_PUBKEY_PEM=" + public)
}
