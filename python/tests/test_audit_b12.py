"""Audit B12: the sync consent covers one collection each, as in the other languages (SPEC.md § 20.1)."""

from lantern.sync import SyncConsent


def test_consent_to_installed_alone_does_not_cover_wishes() -> None:
    consent = SyncConsent("srv", wishes=False, installed=True)
    assert not consent.allows("wishes", write=True)
    assert not consent.allows("wishes", write=False)
    assert consent.allows("installed", write=True)


def test_consent_to_wishes_alone_does_not_cover_installed() -> None:
    consent = SyncConsent("srv", wishes=True, installed=False)
    assert consent.allows("wishes", write=True)
    assert not consent.allows("installed", write=True)
    assert not consent.allows("installed", write=False)
