//! Primary build-artifact producers for registered board compositions.
//!
//! [`BoardDesc`](crate::board_desc::BoardDesc) owns runtime identity and
//! enablement policy. This inventory binds each declared artifact lane to the
//! build target that produces it and to the exact published basename. Keeping
//! that mapping typed prevents operator tools from reconstructing filenames
//! from product aliases.

/// Operator workflow attached to a published primary artifact.
///
/// This is intentionally more specific than the storage/update mechanism in
/// [`BoardDesc`](crate::board_desc::BoardDesc). AM1 and AM2 both use Zynq UBI
/// slot selection, but only AM1 has a managed first-install lane; AM2 remains a
/// restore-verified, already-running-DCENT_OS self-update contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactInstallContract {
    /// Managed signed-package install for the AM1 Zynq lane.
    ManagedS9Install,
    /// Guarded AM2 Zynq inactive-slot self-update (Air & Hydro).
    GuardedAm2SelfUpdate,
    /// Guarded host-written 6-MTD Amlogic rootfs-window workflow.
    GuardedAmlogicRootfsWindow,
    /// Guarded host-written 7-MTD Amlogic UBIFS `nvdata` A/B workflow.
    GuardedAmlogic7MtdNvdata,
    /// Sophgo CV1835 reversible Layer A `/nvdata` service + Layer B `p3` overlay.
    Cv1835NvdataOverlay,
    /// Host-buildable package whose hardware installation is explicitly denied.
    PackageOnlyDenied,
    /// Physical external-media payload; never a `dcent install` package.
    ExternalMedia,
}

impl ArtifactInstallContract {
    /// Stable wire value used by shell/operator tooling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManagedS9Install => "managed_s9_install",
            Self::GuardedAm2SelfUpdate => "guarded_am2_self_update",
            Self::GuardedAmlogicRootfsWindow => "guarded_amlogic_rootfs_window",
            Self::GuardedAmlogic7MtdNvdata => "guarded_amlogic_7mtd_nvdata",
            Self::Cv1835NvdataOverlay => "cv1835_nvdata_overlay",
            Self::PackageOnlyDenied => "package_only_denied",
            Self::ExternalMedia => "external_media",
        }
    }
}

/// One canonical build lane for a registered board target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrimaryArtifactProducer {
    /// Canonical [`BoardDesc`](crate::board_desc::BoardDesc) target.
    pub board_target: &'static str,
    /// Public target accepted by `scripts/build_in_docker.sh`.
    pub build_target: &'static str,
    /// Buildroot defconfig selected by the build target.
    pub defconfig: &'static str,
    /// Board overlay relative to `br2_external_dcentos`.
    pub overlay: &'static str,
    /// Whether the build driver runs the package-only validation lane.
    pub package_validated: bool,
    /// Exact basename published below `output/`.
    pub artifact_filename: &'static str,
    /// Exact operator workflow the artifact may enter.
    pub install_contract: ArtifactInstallContract,
}

/// Complete primary-producer inventory for every registered artifact claim.
pub const PRIMARY_ARTIFACT_PRODUCERS: &[PrimaryArtifactProducer] = &[
    PrimaryArtifactProducer {
        board_target: "am1-s9",
        build_target: "s9",
        defconfig: "dcentos_s9_defconfig",
        overlay: "board/zynq",
        package_validated: true,
        artifact_filename: "dcentos-unit.tar",
        install_contract: ArtifactInstallContract::ManagedS9Install,
    },
    PrimaryArtifactProducer {
        board_target: "am1-s9se",
        build_target: "am1-s9se",
        defconfig: "dcentos_am1-s9se_defconfig",
        overlay: "board/zynq/am1-s9se",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am1-s9se.tar",
        install_contract: ArtifactInstallContract::ManagedS9Install,
    },
    PrimaryArtifactProducer {
        board_target: "am1-s9k",
        build_target: "am1-s9k",
        defconfig: "dcentos_am1-s9k_defconfig",
        overlay: "board/zynq/am1-s9k",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am1-s9k.tar",
        install_contract: ArtifactInstallContract::ManagedS9Install,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19j",
        build_target: "am2-s19jpro",
        defconfig: "dcentos_am2_s19jpro_defconfig",
        overlay: "board/zynq/am2-s19jpro",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19jpro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19j-classic",
        build_target: "am2-s19j-classic",
        defconfig: "dcentos_am2_s19j_classic_defconfig",
        overlay: "board/zynq/am2-s19j-classic",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19j-classic.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19pro",
        build_target: "am2-s19pro",
        defconfig: "dcentos_am2_s19pro_defconfig",
        overlay: "board/zynq/am2-s19pro",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19pro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19",
        build_target: "am2-s19-sysupgrade",
        defconfig: "dcentos_am2_s19_defconfig",
        overlay: "board/zynq/am2-s19",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19a",
        build_target: "am2-s19a-sysupgrade",
        defconfig: "dcentos_am2_s19a_defconfig",
        overlay: "board/zynq/am2-s19a",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19a.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19apro",
        build_target: "am2-s19apro",
        defconfig: "dcentos_am2_s19apro_defconfig",
        overlay: "board/zynq/am2-s19apro",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19apro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19plus",
        build_target: "am2-s19plus-sysupgrade",
        defconfig: "dcentos_am2_s19plus_defconfig",
        overlay: "board/zynq/am2-s19plus",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19plus.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-t19",
        build_target: "am2-t19-sysupgrade",
        defconfig: "dcentos_am2_t19_defconfig",
        overlay: "board/zynq/am2-t19",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-t19.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s17p",
        build_target: "am2-s17pro",
        defconfig: "dcentos_am2_s17pro_zynq_defconfig",
        overlay: "board/zynq/am2-s17pro",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s17pro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s17plus",
        build_target: "am2-s17plus",
        defconfig: "dcentos_am2_s17plus_defconfig",
        overlay: "board/zynq/am2-s17plus",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s17plus.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-t17",
        build_target: "am2-t17",
        defconfig: "dcentos_am2_t17_defconfig",
        overlay: "board/zynq/am2-t17",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-t17.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-t17plus",
        build_target: "am2-t17plus",
        defconfig: "dcentos_am2_t17plus_defconfig",
        overlay: "board/zynq/am2-t17plus",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-t17plus.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s17e",
        build_target: "am2-s17e-sysupgrade",
        defconfig: "dcentos_am2_s17e_defconfig",
        overlay: "board/zynq/am2-s17e",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s17e.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-t17e",
        build_target: "am2-t17e-sysupgrade",
        defconfig: "dcentos_am2_t17e_defconfig",
        overlay: "board/zynq/am2-t17e",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-t17e.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19-hydro",
        build_target: "am2-s19-hydro",
        defconfig: "dcentos_am2_s19_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-t19-hydro",
        build_target: "am2-t19-hydro",
        defconfig: "dcentos_am2_t19_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-t19-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19pro-hydro",
        build_target: "am2-s19pro-hydro",
        defconfig: "dcentos_am2_s19pro_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19pro-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19pro-plus-hydro",
        build_target: "am2-s19pro-plus-hydro",
        defconfig: "dcentos_am2_s19pro_plus_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19pro-plus-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19xp-hydro",
        build_target: "am2-s19xp-hydro",
        defconfig: "dcentos_am2_s19xp_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19xp-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s19exp-hydro",
        build_target: "am2-s19exp-hydro",
        defconfig: "dcentos_am2_s19exp_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s19exp-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-t19pro-hydro",
        build_target: "am2-t19pro-hydro",
        defconfig: "dcentos_am2_t19pro_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-t19pro-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s21-hydro",
        build_target: "am2-s21-hydro",
        defconfig: "dcentos_am2_s21_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s21-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s21xp-hydro",
        build_target: "am2-s21xp-hydro",
        defconfig: "dcentos_am2_s21xp_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s21xp-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s21xp-hydro-hv",
        build_target: "am2-s21xp-hydro-hv",
        defconfig: "dcentos_am2_s21xp_hv_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s21xp-hydro-hv.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s21plus-hydro",
        build_target: "am2-s21plus-hydro",
        defconfig: "dcentos_am2_s21plus_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s21plus-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s21plus-hydro-hv",
        build_target: "am2-s21plus-hydro-hv",
        defconfig: "dcentos_am2_s21plus_hv_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s21plus-hydro-hv.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s21e-hydro",
        build_target: "am2-s21e-hydro",
        defconfig: "dcentos_am2_s21e_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s21e-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am2-s21e-xp-hydro",
        build_target: "am2-s21e-xp-hydro",
        defconfig: "dcentos_am2_s21e_xp_hydro_defconfig",
        overlay: "board/zynq/am2-hydro-common",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am2-s21e-xp-hydro.tar",
        install_contract: ArtifactInstallContract::GuardedAm2SelfUpdate,
    },
    PrimaryArtifactProducer {
        board_target: "am3-bb",
        build_target: "am3-bb",
        defconfig: "dcentos_am3_bb_defconfig",
        overlay: "board/beaglebone/am3-bb",
        package_validated: false,
        artifact_filename: "dcentos-am3-bb-sdcard.tar",
        install_contract: ArtifactInstallContract::ExternalMedia,
    },
    PrimaryArtifactProducer {
        board_target: "am3-bb-s19jpro",
        build_target: "am3-bb-s19jpro",
        defconfig: "dcentos_am3_bb_s19jpro_defconfig",
        overlay: "board/beaglebone/am3-bb-s19jpro",
        package_validated: false,
        artifact_filename: "dcentos-am3-bb-s19jpro-sdcard.tar",
        install_contract: ArtifactInstallContract::ExternalMedia,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s21",
        build_target: "am3-s21",
        defconfig: "dcentos_am3_s21_defconfig",
        overlay: "board/amlogic/am3-s21",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s21.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogicRootfsWindow,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s21pro",
        build_target: "am3-s21pro",
        defconfig: "dcentos_am3_s21pro_defconfig",
        overlay: "board/amlogic/am3-s21pro",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s21pro.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogicRootfsWindow,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s21xp",
        build_target: "am3-s21xp",
        defconfig: "dcentos_am3_s21xp_defconfig",
        overlay: "board/amlogic/am3-s21xp",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s21xp.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogicRootfsWindow,
    },
    PrimaryArtifactProducer {
        board_target: "am3-t21",
        build_target: "am3-t21",
        defconfig: "dcentos_am3_t21_defconfig",
        overlay: "board/amlogic/am3-t21",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-t21.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogicRootfsWindow,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s19k",
        build_target: "am3-s19kpro",
        defconfig: "dcentos_am3_s19kpro_defconfig",
        overlay: "board/amlogic/am3-s19kpro",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s19kpro.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogicRootfsWindow,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s19kpro",
        build_target: "am3-s19kpro-nopic",
        defconfig: "dcentos_am3_s19kpro_nopic_defconfig",
        overlay: "board/amlogic/am3-s19kpro-nopic",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s19kpro-nopic.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogic7MtdNvdata,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s19xp",
        build_target: "am3-s19xp",
        defconfig: "dcentos_am3_s19xp_defconfig",
        overlay: "board/amlogic/am3-s19xp",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s19xp.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogicRootfsWindow,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s19jxp",
        build_target: "am3-s19jxp",
        defconfig: "dcentos_am3_s19jxp_defconfig",
        overlay: "board/amlogic/am3-s19jxp",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s19jxp.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogicRootfsWindow,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s19jproa",
        build_target: "am3-s19jproa",
        defconfig: "dcentos_am3_s19jproa_defconfig",
        overlay: "board/amlogic/am3-s19jproa",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s19jproa.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogic7MtdNvdata,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s19jproplus",
        build_target: "am3-s19jproplus",
        defconfig: "dcentos_am3_s19jproplus_defconfig",
        overlay: "board/amlogic/am3-s19jproplus",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s19jproplus.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogic7MtdNvdata,
    },
    PrimaryArtifactProducer {
        board_target: "am3-s19jpro-aml",
        build_target: "am3-s19jpro-aml",
        defconfig: "dcentos_am3_s19jpro_aml_defconfig",
        overlay: "board/amlogic/am3-s19jpro-aml",
        package_validated: true,
        artifact_filename: "dcentos-sysupgrade-am3-s19jpro-aml.tar",
        install_contract: ArtifactInstallContract::GuardedAmlogic7MtdNvdata,
    },
    PrimaryArtifactProducer {
        board_target: "cv1835-s19jpro",
        build_target: "cv1835-s19jpro",
        defconfig: "dcentos_cv1835_s19jpro_defconfig",
        overlay: "board/cvitek/cv1835-common",
        package_validated: false,
        artifact_filename: "dcentos-cv1835-s19jpro-p3-overlay.cpio.gz",
        install_contract: ArtifactInstallContract::Cv1835NvdataOverlay,
    },
    PrimaryArtifactProducer {
        board_target: "cv1835-s19kpro",
        build_target: "cv1835-s19kpro",
        defconfig: "dcentos_cv1835_s19kpro_defconfig",
        overlay: "board/cvitek/cv1835-common",
        package_validated: false,
        artifact_filename: "dcentos-cv1835-s19kpro-p3-overlay.cpio.gz",
        install_contract: ArtifactInstallContract::Cv1835NvdataOverlay,
    },
    PrimaryArtifactProducer {
        board_target: "cv1835-s19xp",
        build_target: "cv1835-s19xp",
        defconfig: "dcentos_cv1835_s19xp_defconfig",
        overlay: "board/cvitek/cv1835-common",
        package_validated: false,
        artifact_filename: "dcentos-cv1835-s19xp-p3-overlay.cpio.gz",
        install_contract: ArtifactInstallContract::Cv1835NvdataOverlay,
    },
    PrimaryArtifactProducer {
        board_target: "cv1835-s19jxp",
        build_target: "cv1835-s19jxp",
        defconfig: "dcentos_cv1835_s19jxp_defconfig",
        overlay: "board/cvitek/cv1835-common",
        package_validated: false,
        artifact_filename: "dcentos-cv1835-s19jxp-p3-overlay.cpio.gz",
        install_contract: ArtifactInstallContract::Cv1835NvdataOverlay,
    },
    PrimaryArtifactProducer {
        board_target: "cv1835-t21",
        build_target: "cv1835-t21",
        defconfig: "dcentos_cv1835_t21_defconfig",
        overlay: "board/cvitek/cv1835-common",
        package_validated: false,
        artifact_filename: "dcentos-cv1835-t21-p3-overlay.cpio.gz",
        install_contract: ArtifactInstallContract::Cv1835NvdataOverlay,
    },
    PrimaryArtifactProducer {
        board_target: "cv1835-s21plus-hydro",
        build_target: "cv1835-s21plus-hydro",
        defconfig: "dcentos_cv1835_s21plus_hydro_defconfig",
        overlay: "board/cvitek/cv1835-common",
        package_validated: false,
        artifact_filename: "dcentos-cv1835-s21plus-hydro-p3-overlay.cpio.gz",
        install_contract: ArtifactInstallContract::Cv1835NvdataOverlay,
    },
];

/// One remint artifact lane (wave-19 aml-route program): a journey/lab
/// capsule derived from a REAL drop-1 base capsule by
/// `scripts/build_am3_route_capsule.py`. No native buildroot defconfig
/// exists for these targets, so the primary-producer laws (shipped-
/// defconfig equality, build-driver case arms) deliberately do not apply;
/// the artifact's authority is the committed twin journey plus the
/// REMINT-PROVENANCE lineage. Install stays denied — these are not
/// production capsules and never enter an install contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemintArtifactProducer {
    /// Canonical [`BoardDesc`](crate::board_desc::BoardDesc) target.
    pub board_target: &'static str,
    /// Drop-1 board whose REAL capsule is the mint base.
    pub drop1_base: &'static str,
    /// Host-side builder (repo-relative) that performs the remint.
    pub builder: &'static str,
    /// Exact basename the builder publishes below its scratch lane.
    pub artifact_filename: &'static str,
    /// One-line authority ceiling, in our words.
    pub provenance: &'static str,
}

/// Complete remint-producer inventory for every remint artifact claim
/// (wave-19 `am3_route_targets.tsv`, `lane-remint` rows).
pub const REMINT_ARTIFACT_PRODUCERS: &[RemintArtifactProducer] = &[
    RemintArtifactProducer {
        board_target: "am3-s19jplus",
        drop1_base: "am3-s19jpro-aml",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-am3-s19jplus.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s19jpro-aml drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "am3-s19-88",
        drop1_base: "am3-s19jpro-aml",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-am3-s19-88.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s19jpro-aml drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "am3-s19-126",
        drop1_base: "am3-s19jpro-aml",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-am3-s19-126.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s19jpro-aml drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "am3-s19xp-plus",
        drop1_base: "am3-s19xp",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-am3-s19xp-plus.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s19xp drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "amlogic-s21plus",
        drop1_base: "am3-s21",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-amlogic-s21plus.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s21 drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "amlogic-s21proplus",
        drop1_base: "am3-s21pro",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-amlogic-s21proplus.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s21pro drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "amlogic-s21plusplus",
        drop1_base: "am3-s21",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-amlogic-s21plusplus.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s21 drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "amlogic-s21xpimm",
        drop1_base: "am3-s21xp",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-amlogic-s21xpimm.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s21xp drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "amlogic-s21imm",
        drop1_base: "am3-s21",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-amlogic-s21imm.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s21 drop-1 base; lane dev-key signed, install denied.",
    },
    RemintArtifactProducer {
        board_target: "amlogic-s21ehydro",
        drop1_base: "am3-s21",
        builder: "scripts/build_am3_route_capsule.py",
        artifact_filename: "dcentos-sysupgrade-amlogic-s21ehydro.tar",
        provenance: "Twin-journey lab capsule reminted from the real am3-s21 drop-1 base; lane dev-key signed, install denied.",
    },
];

/// Resolve one canonical board target to its primary artifact producer.
pub fn primary_artifact_producer(board_target: &str) -> Option<&'static PrimaryArtifactProducer> {
    PRIMARY_ARTIFACT_PRODUCERS
        .iter()
        .find(|producer| producer.board_target == board_target)
}

/// Stable, versioned producer manifest for non-Rust operator tooling.
pub fn artifact_producer_manifest_json() -> String {
    let mut out = String::from("{\n  \"schema\": 2,\n  \"producers\": [\n");
    for (index, producer) in PRIMARY_ARTIFACT_PRODUCERS.iter().enumerate() {
        if index != 0 {
            out.push_str(",\n");
        }
        out.push_str(&format!(
            concat!(
                "    {{\"board_target\":\"{}\",\"build_target\":\"{}\",",
                "\"artifact_filename\":\"{}\",\"install_contract\":\"{}\"}}"
            ),
            producer.board_target,
            producer.build_target,
            producer.artifact_filename,
            producer.install_contract.as_str(),
        ));
    }
    out.push_str("\n  ],\n  \"remint_producers\": [\n");
    for (index, producer) in REMINT_ARTIFACT_PRODUCERS.iter().enumerate() {
        if index != 0 {
            out.push_str(",\n");
        }
        out.push_str(&format!(
            concat!(
                "    {{\"board_target\":\"{}\",\"drop1_base\":\"{}\",",
                "\"builder\":\"{}\",\"artifact_filename\":\"{}\",",
                "\"install_contract\":\"remint_from_drop1_base\",\"provenance\":\"{}\"}}"
            ),
            producer.board_target,
            producer.drop1_base,
            producer.builder,
            producer.artifact_filename,
            producer.provenance,
        ));
    }
    out.push_str("\n  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_desc::{BoardDesc, BoardFamily};
    use dcent_schema::hardware::{
        ArtifactKind, ImplementationMaturity, InstallAuthorization, StorageTopology,
        UpdateMechanism,
    };
    use std::collections::BTreeSet;

    #[test]
    fn producer_targets_are_unique_and_cover_every_artifact_claim() {
        let mut claimed: Vec<_> = BoardDesc::all_registered()
            .iter()
            .filter(|board| board.enablement.artifact_kind != ArtifactKind::None)
            .map(|board| board.board_target)
            .collect();
        //  union: coverage is primary ∪ remint. Remint lanes
        // (wave-19 aml-route `lane-remint` rows) hold artifact claims whose
        // producer is the remint builder from a REAL drop-1 base — no
        // native defconfig lane exists, so they can never sit in the
        // primary table without breaking the shipped-defconfig law.
        let primary: BTreeSet<&str> = PRIMARY_ARTIFACT_PRODUCERS
            .iter()
            .map(|producer| producer.board_target)
            .collect();
        let remint: BTreeSet<&str> = REMINT_ARTIFACT_PRODUCERS
            .iter()
            .map(|producer| producer.board_target)
            .collect();
        assert!(
            primary.is_disjoint(&remint),
            "a board target is both a primary and a remint producer"
        );
        let mut mapped: Vec<_> = primary.union(&remint).copied().collect();
        claimed.sort_unstable();
        mapped.sort_unstable();
        assert_eq!(
            claimed, mapped,
            "artifact claims and the union of primary + remint producer inventories drifted"
        );
        assert_eq!(
            mapped.iter().copied().collect::<BTreeSet<_>>().len(),
            mapped.len(),
            "primary producer target is duplicated"
        );
    }

    #[test]
    fn published_filenames_are_safe_unique_basenames() {
        let mut filenames = BTreeSet::new();
        for producer in PRIMARY_ARTIFACT_PRODUCERS {
            assert!(!producer.artifact_filename.is_empty());
            assert!(!producer.artifact_filename.contains(['/', '\\']));
            assert!(!producer.artifact_filename.contains(".."));
            assert!(
                filenames.insert(producer.artifact_filename),
                "duplicate artifact filename {}",
                producer.artifact_filename
            );
        }
        // Remint filenames join the same global uniqueness + safety law.
        for producer in REMINT_ARTIFACT_PRODUCERS {
            assert!(!producer.artifact_filename.is_empty());
            assert!(!producer.artifact_filename.contains(['/', '\\']));
            assert!(!producer.artifact_filename.contains(".."));
            assert!(
                filenames.insert(producer.artifact_filename),
                "duplicate artifact filename {}",
                producer.artifact_filename
            );
            assert!(
                BoardDesc::lookup(producer.board_target).is_some(),
                "remint producer target {} is not a registered board",
                producer.board_target
            );
            assert!(
                BoardDesc::lookup(producer.drop1_base).is_some(),
                "remint drop-1 base {} is not a registered board",
                producer.drop1_base
            );
        }
    }

    #[test]
    fn install_contracts_match_typed_board_topology() {
        for producer in PRIMARY_ARTIFACT_PRODUCERS {
            let board = BoardDesc::lookup(producer.board_target)
                .unwrap_or_else(|| panic!("missing descriptor {}", producer.board_target));
            match producer.install_contract {
                ArtifactInstallContract::ManagedS9Install => {
                    assert!(
                        matches!(producer.board_target, "am1-s9" | "am1-s9se" | "am1-s9k"),
                        "unexpected AM1 managed producer {}",
                        producer.board_target
                    );
                    assert!(producer.package_validated);
                    assert_eq!(board.family, BoardFamily::Zynq);
                    assert!(board.enablement.update_mechanism.is_ubi_env_writer());
                    if producer.board_target == "am1-s9" {
                        assert_eq!(
                            board.enablement.update_mechanism,
                            UpdateMechanism::ZynqUbiFwSetenvStockWebUiEraA
                        );
                    }
                    assert_eq!(
                        board.enablement.artifact_kind,
                        ArtifactKind::SysupgradeBundle
                    );
                }
                ArtifactInstallContract::GuardedAm2SelfUpdate => {
                    assert!(producer.board_target.starts_with("am2-"));
                    assert_eq!(board.family, BoardFamily::Zynq);
                    assert_eq!(
                        board.enablement.update_mechanism,
                        UpdateMechanism::ZynqUbiFwSetenv
                    );
                    assert_eq!(
                        board.enablement.artifact_kind,
                        ArtifactKind::SysupgradeBundle
                    );
                }
                ArtifactInstallContract::GuardedAmlogicRootfsWindow => {
                    assert_eq!(board.family, BoardFamily::Amlogic);
                    assert_eq!(
                        board.enablement.update_mechanism,
                        UpdateMechanism::HostRootfsWindow
                    );
                    assert_eq!(
                        board.enablement.artifact_kind,
                        ArtifactKind::SysupgradeBundle
                    );
                }
                ArtifactInstallContract::GuardedAmlogic7MtdNvdata => {
                    assert_eq!(board.family, BoardFamily::Amlogic);
                    assert_eq!(
                        board.enablement.update_mechanism,
                        UpdateMechanism::HostNvdataUbifs
                    );
                    assert_eq!(
                        board.enablement.artifact_kind,
                        ArtifactKind::SysupgradeBundle
                    );
                }
                ArtifactInstallContract::Cv1835NvdataOverlay => {
                    assert_eq!(board.family, BoardFamily::Cvitek);
                    assert_eq!(
                        board.enablement.update_mechanism,
                        UpdateMechanism::Cv1835NvdataOverlay
                    );
                    assert_eq!(
                        board.enablement.artifact_kind,
                        ArtifactKind::SysupgradeBundle
                    );
                }
                ArtifactInstallContract::PackageOnlyDenied => {
                    assert_eq!(
                        board.enablement.artifact_kind,
                        ArtifactKind::SysupgradeBundle
                    );
                    match board.family {
                        BoardFamily::Amlogic => {
                            assert_eq!(board.enablement.storage_topology, StorageTopology::Unknown);
                            assert_eq!(board.enablement.update_mechanism, UpdateMechanism::None);
                            assert_eq!(
                                board.enablement.install_authorization,
                                InstallAuthorization::Denied
                            );
                            assert_eq!(
                                board.enablement.update_maturity,
                                ImplementationMaturity::NotImplemented
                            );
                            assert!(!board.enablement.allows_persistent_update());
                        }
                        BoardFamily::Zynq => {
                            // 2026-08-27 armada (C1): the package-only Zynq
                            // lane covers the four 17-series siblings
                            // (am2-s17p plus B2's three shipped boards).
                            assert!(
                                matches!(
                                    producer.board_target,
                                    "am2-s17p"
                                        | "am2-s17plus"
                                        | "am2-t17"
                                        | "am2-t17plus"
                                        | "am1-s9se"
                                        | "am1-s9k"
                                ),
                                "unexpected Zynq package-only producer {}",
                                producer.board_target
                            );
                            assert_eq!(
                                board.enablement.install_authorization,
                                InstallAuthorization::Denied
                            );
                            assert_eq!(
                                board.enablement.update_mechanism,
                                UpdateMechanism::ZynqUbiFwSetenv
                            );
                        }
                        family => panic!(
                            "unexpected package-only family {family:?} for {}",
                            producer.board_target
                        ),
                    }
                }
                ArtifactInstallContract::ExternalMedia => {
                    assert!(!producer.package_validated);
                    assert_eq!(board.family, BoardFamily::BeagleBone);
                    assert_eq!(board.enablement.update_mechanism, UpdateMechanism::SdImage);
                    assert_eq!(board.enablement.artifact_kind, ArtifactKind::SdCardPayload);
                }
            }
        }
    }

    #[test]
    fn committed_manifest_matches_typed_inventory() {
        let committed = include_str!("../../../docs/architecture/artifact_producers.json");
        assert_eq!(
            committed.replace("\r\n", "\n"),
            artifact_producer_manifest_json(),
            "artifact_producers.json drifted from the typed producer inventory"
        );
    }

    #[test]
    fn sysupgrade_producers_emit_their_published_filename_in_install_metadata() {
        let project_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("dcentrald-common lives under DCENT_OS_Antminer/dcentrald");
        let s9_packager = include_str!("../../../scripts/package_sysupgrade.sh");
        assert!(
            s9_packager.contains("ARTIFACT_FILENAME=${OUTPUT_FILE##*/}"),
            "S9 packager must derive metadata from its actual output basename"
        );
        assert!(
            !s9_packager.contains("am2-s19j"),
            "S9 packager must not duplicate the dedicated AM2 artifact producer"
        );
        assert_eq!(
            s9_packager
                .matches(r#""install_command": "dcent install <ip> -f $ARTIFACT_FILENAME""#)
                .count(),
            2,
            "both signed and unsigned S9 manifests must use the actual output basename"
        );

        let common_helper = include_str!("../../../scripts/lib/sysupgrade_package_common.sh");
        assert!(
            common_helper.contains("dcent_require_toolbox_install_contract"),
            "shared package helper must validate operator-command safety"
        );
        assert!(
            common_helper.contains(
                "dcent_require_toolbox_install_contract \"$install_command\" \"$install_mode\""
            ),
            "manifest writer must invoke the operator-command safety gate"
        );

        for producer in PRIMARY_ARTIFACT_PRODUCERS {
            let board = BoardDesc::lookup(producer.board_target)
                .unwrap_or_else(|| panic!("missing descriptor {}", producer.board_target));
            if board.enablement.artifact_kind != ArtifactKind::SysupgradeBundle
                || producer.board_target == "am1-s9"
            {
                continue;
            }
            let post_image = project_root
                .join("br2_external_dcentos")
                .join(producer.overlay)
                .join("post-image.sh");
            let source = std::fs::read_to_string(&post_image)
                .unwrap_or_else(|error| panic!("read {}: {error}", post_image.display()));
            let shared_amlogic =
                include_str!("../../../br2_external_dcentos/board/amlogic/post-image-family.sh");
            // 05124af24 moved the exact A126/Plus120 package build onto the
            // shared am3-bm1362-nopic builder; follow that exec wrapper too.
            let shared_bm1362_nopic = include_str!(
                "../../../br2_external_dcentos/board/amlogic/am3-bm1362-nopic/post-image.sh"
            );
            let shared_zynq17 =
                include_str!("../../../br2_external_dcentos/board/zynq/post-image-17-family.sh");
            let metadata_source = if source.lines().any(|line| {
                line.trim_start().starts_with("exec ")
                    && (line.contains("am3-s21/post-image.sh")
                        || line.contains("post-image-family.sh"))
            }) {
                shared_amlogic
            } else if source.lines().any(|line| {
                line.trim_start().starts_with("exec ")
                    && line.contains("am3-bm1362-nopic/post-image.sh")
            }) {
                shared_bm1362_nopic
            } else if source.lines().any(|line| {
                line.trim_start().starts_with("exec ") && line.contains("post-image-17-family.sh")
            }) {
                shared_zynq17
            } else {
                source.as_str()
            };
            if producer.install_contract == ArtifactInstallContract::PackageOnlyDenied {
                let denial_source = metadata_source;
                assert!(denial_source.contains("DCENT_TOOLBOX_INSTALL_MODE=package_only_denied"));
                assert!(denial_source.contains("DCENT_PACKAGE_INSTALLABLE=false"));
                assert!(denial_source.contains("DCENT_TOOLBOX_INSTALL_COMMAND="));
                assert!(denial_source.contains("DCENT_TOOLBOX_UPDATE_COMMAND="));
                continue;
            }
            if producer.install_contract == ArtifactInstallContract::Cv1835NvdataOverlay {
                assert!(
                    metadata_source.contains("dcentos-${BOARD_TARGET}-p3-overlay.cpio.gz"),
                    "{} CV1835 post-image must emit p3 reversible overlay archive",
                    producer.board_target
                );
                assert!(
                    metadata_source.contains("dcentos.cv1835-p3-reversible-overlay/v1"),
                    "{} CV1835 post-image must emit reversible p3 manifest schema",
                    producer.board_target
                );
                continue;
            }
            let required_args = match producer.install_contract {
                ArtifactInstallContract::ManagedS9Install => "",
                ArtifactInstallContract::GuardedAm2SelfUpdate => concat!(
                    " --artifact-dir <restore_verified_dir>",
                    " --accept-am2-persistent-lab --i-have-recovery"
                ),
                ArtifactInstallContract::GuardedAmlogicRootfsWindow
                | ArtifactInstallContract::GuardedAmlogic7MtdNvdata => {
                    " --artifact-dir <restore_verified_dir>"
                }
                ArtifactInstallContract::Cv1835NvdataOverlay
                | ArtifactInstallContract::ExternalMedia
                | ArtifactInstallContract::PackageOnlyDenied => {
                    panic!(
                        "unexpected sysupgrade post-image contract for {}",
                        producer.board_target
                    )
                }
            };
            let expected = format!(
                "DCENT_TOOLBOX_INSTALL_COMMAND=\"dcent install <ip> -f {}{}\"",
                producer.artifact_filename, required_args
            );
            let actual = metadata_source
                .lines()
                .map(str::trim_start)
                .find(|line| line.starts_with("DCENT_TOOLBOX_INSTALL_COMMAND="))
                .unwrap_or_else(|| {
                    panic!(
                        "{} post-image omits DCENT_TOOLBOX_INSTALL_COMMAND",
                        producer.board_target
                    )
                });
            // Dynamic OUTPUT_BASENAME / BOARD_NAME matching for shared and
            // per-board post-image builders.
            let expected_board_var = format!(
                "DCENT_TOOLBOX_INSTALL_COMMAND=\"dcent install <ip> -f dcentos-sysupgrade-${{BOARD_NAME}}.tar{}\"",
                required_args
            );
            let expected_basename_var = format!(
                "DCENT_TOOLBOX_INSTALL_COMMAND=\"dcent install <ip> -f ${{OUTPUT_BASENAME}}{}\"",
                required_args
            );
            let dynamic_basename = metadata_source
                .contains(&format!("OUTPUT_BASENAME=\"{}\"", producer.artifact_filename))
                || metadata_source.contains(&format!(
                    "OUTPUT_TAR=\"${{BINARIES_DIR}}/{}\"",
                    producer.artifact_filename
                ))
                || metadata_source.contains("OUTPUT_BASENAME=\"dcentos-sysupgrade-${BOARD_NAME}.tar\"")
                || metadata_source.contains("OUTPUT_BASENAME=\"dcentos-sysupgrade-${BUILD_TARGET}.tar\"")
                || metadata_source.contains("OUTPUT_TAR=\"${BINARIES_DIR}/dcentos-sysupgrade-${BOARD_NAME}.tar\"");
            let dynamic_match = dynamic_basename
                && (actual == expected_board_var || actual == expected_basename_var);
            assert!(
                actual == expected || dynamic_match,
                "{} install metadata does not encode its exact operator contract: {}",
                producer.board_target,
                actual
            );
            assert!(
                !actual.contains(" --yes"),
                "{} install metadata must preserve interactive confirmation",
                producer.board_target
            );
            assert!(
                !actual.contains("--accept-vnish-aml-rootfs-window"),
                "{} package metadata must not pre-acknowledge a source-specific gate",
                producer.board_target
            );
        }
    }
}
