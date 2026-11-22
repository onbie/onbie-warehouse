"""Streamlit UI for OWNER account security (sidebar expander, OWNER PIN sessions only).

All logic lives in step_up / totp_enrollment / owner_recovery / account_admin (each re-checks
the session server-side); this module only renders and shows messages. Secrets handling:
  * the TOTP QR / secret and the 10 recovery codes are rendered in the very run that created
    them and are NEVER written to session state, so the next rerun no longer has them;
  * passwords and codes live only in form widgets and are passed straight to the primitives.
"""
import urllib.parse

import auth_guard
import account_admin
import owner_recovery
import step_up
import totp_enrollment
from auth_guard import AuthError, KIND_OWNER_PIN

_CONFIRM_KEY = "_owner_totp_reset_confirm"       # user id awaiting the second click (not a secret)
_REGISTERED_NOTICE = "_owner_totp_registered_notice"


def _qr_svg(value):
    """Raw SVG text for st.image, or None. Supabase documents the QR as SVG (often shown as a
    "data:image/svg+xml;utf-8,<svg ...>" URL): both shapes are accepted, anything else is
    not rendered (the manual key is always shown). st.image renders it as an image, never as HTML."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.lower().startswith("data:image/svg+xml"):
        text = urllib.parse.unquote(text.partition(",")[2]).strip()
    return text if text.lower().startswith("<svg") and len(text) < 200_000 else None


def _owner_pin_user():
    try:
        user = auth_guard.current_user(touch=False)
    except AuthError:
        return None
    return user if user and user.get("kind") == KIND_OWNER_PIN and auth_guard.is_owner() else None


def _show(st, exc):
    kind = st.warning if isinstance(exc, auth_guard.StepUpRequired) else st.error
    kind(f"❌ {exc}")


def _grant_state(st):
    if step_up.grant_ready():
        g = auth_guard._session().get(step_up.GRANT_KEY) or {}
        left = max(0, int(g.get("expires_at", 0) - auth_guard._clock()))
        st.success(f"✅ Verifikasi tambahan aktif ({left} detik tersisa). Berlaku untuk SATU aksi sensitif.")
        return True
    st.info("Belum ada verifikasi tambahan aktif. Aksi sensitif (reset TOTP, kode pemulihan, akun OWNER, "
            "hubungkan Shopee/TikTok) meminta password + kode TOTP; berlaku 5 menit dan hanya untuk satu aksi.")
    return False


def render_step_up_form(st):
    """Password + TOTP step-up for the current OWNER. Reruns on success so a pending OAuth completes."""
    with st.form("owner_step_up_form", clear_on_submit=True):
        email = st.text_input("Email akun Supabase OWNER", key="su_email")
        password = st.text_input("Password", type="password", key="su_password")
        code = st.text_input("Kode TOTP (6 digit)", max_chars=7, key="su_code")
        submitted = st.form_submit_button("🔐 Verifikasi")
    if not submitted:
        return
    try:
        step_up.verify_step_up(email, password, code)
    except AuthError as e:
        _show(st, e)
        return
    st.rerun()


def _render_enrollment(st, status):
    if status["registered"]:
        st.caption("✅ Faktor TOTP sudah terdaftar. Penggantian hanya lewat kode pemulihan atau reset OWNER lain.")
        return
    if not status["linked"]:
        st.warning("Akun OWNER ini belum ditautkan ke akun Supabase Auth. Minta operator (OWNER_TOTP_BOOTSTRAP.md).")
        return
    if not (status["window_open"] or status["in_progress"]):
        st.warning("Pendaftaran TOTP belum dibuka. Pendaftaran pertama HANYA dibuka oleh operator "
                   "(langkah di OWNER_TOTP_BOOTSTRAP.md). Setelah kode pemulihan dipakai atau OWNER lain "
                   "mereset, jendela 15 menit terbuka otomatis.")
        return
    st.markdown("**Daftarkan authenticator (TOTP)**")
    with st.form("owner_totp_begin_form", clear_on_submit=True):
        email = st.text_input("Email akun Supabase OWNER", key="en_email")
        password = st.text_input("Password", type="password", key="en_password")
        begin = st.form_submit_button("Tampilkan QR")
    if begin:
        try:
            qr = totp_enrollment.begin_enrollment(email, password)
        except AuthError as e:
            _show(st, e)
        else:
            svg = _qr_svg(qr["qr_svg"])
            if svg:
                st.image(svg)
            else:
                st.warning("QR tidak dapat ditampilkan. Ketik kunci di bawah secara manual di aplikasi authenticator.")
            st.caption("Scan dengan aplikasi authenticator, atau ketik kunci ini. QR dan kunci HANYA tampil sekali; "
                       "jika terlewat, mulai lagi dari awal.")
            st.code(qr["secret"])
            del qr
    if totp_enrollment.enrollment_in_progress():
        st.caption("Setelah scan, masukkan kode 6 digit pertama (berlaku 10 menit sejak QR dibuat).")
        with st.form("owner_totp_complete_form", clear_on_submit=True):
            email = st.text_input("Email akun Supabase OWNER", key="ec_email")
            password = st.text_input("Password", type="password", key="ec_password")
            code = st.text_input("Kode TOTP (6 digit)", max_chars=7, key="ec_code")
            c1, c2 = st.columns(2)
            done = c1.form_submit_button("✅ Selesaikan")
            cancel = c2.form_submit_button("Batal")
        if cancel:
            totp_enrollment.cancel_enrollment()
            st.rerun()
        if done:
            try:
                totp_enrollment.complete_enrollment(email, password, code)
            except AuthError as e:
                _show(st, e)
                if not totp_enrollment.enrollment_in_progress():
                    st.info("Pendaftaran dihentikan. Mulai lagi dari awal (jika jendela masih terbuka).")
            else:
                st.session_state[_REGISTERED_NOTICE] = True
                st.rerun()


def _render_recovery_codes(st, has_factor):
    st.markdown("**Kode pemulihan (10 kode, sekali pakai)**")
    if not has_factor:
        st.caption("Tersedia setelah faktor TOTP terdaftar.")
        return
    st.caption("Membuat set baru MENGGANTI semua kode lama. Butuh verifikasi tambahan (dipakai satu kali).")
    if st.button("🗝️ Buat kode pemulihan baru", key="btn_recovery_generate"):
        try:
            codes = owner_recovery.generate_recovery_codes()
        except AuthError as e:
            _show(st, e)
        else:
            st.success("Kode pemulihan baru dibuat. Simpan SEKARANG di tempat aman (mis. dicetak).")
            st.code("\n".join(codes))
            st.warning("Kode hanya tampil SEKALI ini. Setelah halaman dimuat ulang tidak bisa dilihat lagi.")
            del codes


def _render_recovery_redeem(st, has_factor):
    if not has_factor:
        return
    with st.expander("📱 Authenticator hilang? Pakai kode pemulihan"):
        st.caption("Memakai SATU kode: faktor TOTP dihapus, semua sesi OWNER ini berakhir, lalu Anda login ulang "
                   "dan mendaftarkan authenticator baru dalam 15 menit. Tidak butuh verifikasi tambahan.")
        with st.form("owner_recovery_form", clear_on_submit=True):
            code = st.text_input("Kode pemulihan (NN-XXXX-XXXX-XXXX-XXXX)", key="rc_code")
            go = st.form_submit_button("Pakai kode")
        if go:
            try:
                owner_recovery.redeem_recovery_code(code)
            except AuthError as e:
                _show(st, e)
            else:
                st.success("✅ Kode diterima. Faktor TOTP dihapus dan sesi diakhiri. Login ulang dengan username + PIN, "
                           "lalu daftarkan authenticator baru dalam 15 menit.")
                st.stop()


def _render_reset_other(st):
    try:
        owners = account_admin.list_owner_security()
    except AuthError as e:
        _show(st, e)
        return
    if not owners:
        return
    st.markdown("**Reset TOTP OWNER lain**")
    st.caption("Untuk OWNER yang kehilangan authenticator DAN kode pemulihan. Butuh verifikasi tambahan Anda. "
               "Sesi OWNER itu berakhir, kode pemulihannya dihapus, dan ia punya 15 menit untuk mendaftar ulang.")
    for o in owners:
        uid = o["user_id"]
        state = ("✅ TOTP terdaftar" if o["has_factor"] else "⚠️ belum ada TOTP") + ("" if o["is_active"] else " · ⛔ nonaktif")
        st.markdown(f"**{o['username']}** — {state}")
        if st.session_state.get(_CONFIRM_KEY) == uid:
            c1, c2 = st.columns(2)
            if c1.button("✅ Ya, reset", key=f"btn_totp_reset_yes_{uid}"):
                st.session_state.pop(_CONFIRM_KEY, None)
                try:
                    account_admin.reset_owner_totp(uid)
                except AuthError as e:
                    _show(st, e)
                else:
                    st.success(f"TOTP {o['username']} direset. Jendela pendaftaran 15 menit terbuka untuknya.")
            if c2.button("Batal", key=f"btn_totp_reset_no_{uid}"):
                st.session_state.pop(_CONFIRM_KEY, None)
                st.rerun()
        elif st.button("Reset TOTP", key=f"btn_totp_reset_{uid}"):
            st.session_state[_CONFIRM_KEY] = uid
            st.rerun()


def render_owner_security_panel(st=None):
    if st is None:
        import streamlit as st
    if _owner_pin_user() is None:
        return                                           # legacy OWNER / PACKER / anonymous: nothing to show
    if st.session_state.pop(_REGISTERED_NOTICE, None):
        st.success("✅ Faktor TOTP terdaftar. Buat kode pemulihan sekarang (butuh verifikasi tambahan).")
    try:
        status = totp_enrollment.enrollment_status()
    except AuthError as e:
        _show(st, e)
        return
    if status["registered"]:
        st.markdown("**Verifikasi tambahan (password + TOTP)**")
        _grant_state(st)
        render_step_up_form(st)
        st.divider()
    _render_enrollment(st, status)
    st.divider()
    _render_recovery_codes(st, status["registered"])
    _render_recovery_redeem(st, status["registered"])
    if status["registered"]:
        st.divider()
        _render_reset_other(st)


def needs_attention():
    """True when the panel should be expanded (a pending OAuth code waits for a step-up, or an enrolment is open)."""
    return step_up.has_pending_oauth("shopee") or step_up.has_pending_oauth("tiktok") or totp_enrollment.enrollment_in_progress()
