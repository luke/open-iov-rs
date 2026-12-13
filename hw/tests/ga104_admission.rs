//! GA104 (RTX 3070 Ti) detection, identity and fail-closed behaviour.
//!
//! GA104 shares the GA102 HAL, GSP firmware bundle and GMMU geometry, so this
//! tree deliberately maps the whole GA104 family onto
//! [`SupportedProfile::Ga102Rtx3090`] rather than inventing a second profile
//! with identical capabilities. What this file pins is the part that is *not*
//! shared: the card must report itself to the guest as a GA104, and every
//! identity mismatch must still fail closed.

use vgpu_core::arch::SupportedProfile;
use vgpu_hw::chip::{
    ChipDetectError, ChipId, ChipProbeInput, RegReadState, detect_chip, pci_is_supported_candidate,
};
use vgpu_hw::ga102::{GA102_PMC_BOOT_0, GA102_PMC_BOOT_42, PCI_DEVICE_GA102};
use vgpu_hw::ga104::{GA104_PMC_BOOT_0, GA104_PMC_BOOT_42, PCI_DEVICE_GA104_RTX3070TI};
use vgpu_hw::gb202::{GB202_PMC_BOOT_0, GB202_PMC_BOOT_42};

fn probe(dev: u16, boot0: u32, boot42: u32) -> ChipProbeInput {
    ChipProbeInput {
        pci_vendor: 0x10de,
        pci_device: dev,
        boot0: RegReadState::Valid(boot0),
        boot42: RegReadState::Valid(boot42),
    }
}

#[test]
fn rtx_3070_ti_is_admitted() {
    assert!(pci_is_supported_candidate(0x10de, PCI_DEVICE_GA104_RTX3070TI));
}

#[test]
fn ga104_maps_to_the_ga102_profile() {
    let det = detect_chip(&probe(
        PCI_DEVICE_GA104_RTX3070TI,
        GA104_PMC_BOOT_0,
        GA104_PMC_BOOT_42,
    ))
    .expect("GA104 silicon must be admitted");

    // Same profile and descriptor as GA102: identical capabilities, no fork.
    assert_eq!(det.profile, SupportedProfile::Ga102Rtx3090);
    assert_eq!(det.descriptor.chip_id, ChipId::Ga104);
    assert_eq!(det.descriptor.profile, Some(SupportedProfile::Ga102Rtx3090));

    // ... but the guest must see a GA104, with the measured identity, not a
    // host-derived guess.
    assert_eq!(det.guest_id.pci_device, PCI_DEVICE_GA104_RTX3070TI);
    assert_eq!(det.guest_id.bar0_pmc_boot_0, GA104_PMC_BOOT_0);
    assert_eq!(det.guest_id.bar0_pmc_boot_42, GA104_PMC_BOOT_42);

    // GMMU geometry and firmware bundle are the GA102 ones.
    assert_eq!(det.caps.gpu_va_bits, 49);
    assert_eq!(
        det.descriptor.fw_manifest,
        vgpu_hw::chip::FirmwareManifestId::Ga102R570_144
    );
}

#[test]
fn plain_rtx_3070_is_admitted_but_does_not_claim_the_measured_identity() {
    // 0x2484 (RTX 3070) is the same die and is admitted by the family arm, but
    // only the measured 3070 Ti SKU gets the validated guest identity.
    assert!(pci_is_supported_candidate(0x10de, 0x2484));
    let det = detect_chip(&probe(0x2484, GA104_PMC_BOOT_0, GA104_PMC_BOOT_42))
        .expect("0x2484 is part of the admitted GA104 family");
    assert_eq!(det.descriptor.chip_id, ChipId::Ga104);
    assert_eq!(det.guest_id.pci_device, 0x2484);
}

#[test]
fn ga104_pci_id_with_ga102_silicon_fails_closed() {
    assert_eq!(
        detect_chip(&probe(
            PCI_DEVICE_GA104_RTX3070TI,
            GA102_PMC_BOOT_0,
            GA102_PMC_BOOT_42
        )),
        Err(ChipDetectError::UnsupportedSilicon(ChipId::Ga102))
    );
}

#[test]
fn ga104_pci_id_with_gb202_silicon_fails_closed() {
    assert_eq!(
        detect_chip(&probe(
            PCI_DEVICE_GA104_RTX3070TI,
            GB202_PMC_BOOT_0,
            GB202_PMC_BOOT_42
        )),
        Err(ChipDetectError::UnsupportedSilicon(ChipId::Gb202))
    );
}

#[test]
fn ga104_pci_id_with_unreadable_identity_fails_closed() {
    let mut p = probe(PCI_DEVICE_GA104_RTX3070TI, GA104_PMC_BOOT_0, GA104_PMC_BOOT_42);
    p.boot0 = RegReadState::Unread;
    assert_eq!(detect_chip(&p), Err(ChipDetectError::MissingIdentity));

    let mut p = probe(PCI_DEVICE_GA104_RTX3070TI, GA104_PMC_BOOT_0, GA104_PMC_BOOT_42);
    p.boot0 = RegReadState::Valid(0xffff_ffff);
    assert_eq!(detect_chip(&p), Err(ChipDetectError::InvalidRegisterRead));
}

#[test]
fn ga102_admission_is_unchanged() {
    // The existing reference path must keep working bit-for-bit.
    let det = detect_chip(&probe(PCI_DEVICE_GA102, GA102_PMC_BOOT_0, GA102_PMC_BOOT_42))
        .expect("GA102 must still be admitted");
    assert_eq!(det.profile, SupportedProfile::Ga102Rtx3090);
}
