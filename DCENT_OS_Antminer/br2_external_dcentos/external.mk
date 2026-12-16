include $(sort $(wildcard $(BR2_EXTERNAL_DCENTOS_PATH)/packages/*/*.mk))

# m4 1.4.20's bundled gnulib redeclarations collide with glibc 2.43's
# C23 qualifier-generic macros on GCC 15. Keep the fix host/package scoped;
# neither the target compiler nor the nested Buildroot checkout is changed.
ifeq ($(M4_VERSION),1.4.20)
define DCENTOS_HOST_M4_CONST_GENERIC_PATCH
	$(APPLY_PATCHES) $(@D) $(BR2_EXTERNAL_DCENTOS_PATH)/patches/host-m4 \*.patch
endef
HOST_M4_POST_PATCH_HOOKS += DCENTOS_HOST_M4_CONST_GENERIC_PATCH
endif

# The same host-only gnulib collision also affects libunistring 1.4.1.
ifeq ($(LIBUNISTRING_VERSION),1.4.1)
define DCENTOS_HOST_LIBUNISTRING_CONST_GENERIC_PATCH
	$(APPLY_PATCHES) $(@D) $(BR2_EXTERNAL_DCENTOS_PATH)/patches/host-libunistring \*.patch
endef
HOST_LIBUNISTRING_POST_PATCH_HOOKS += DCENTOS_HOST_LIBUNISTRING_CONST_GENERIC_PATCH
endif

# C23 generic searches preserve const input types on GCC 15/glibc 2.43.
# Correct the two private host DTC 1.7.2 callers without relaxing warnings.
ifeq ($(DTC_VERSION),1.7.2)
define DCENTOS_HOST_DTC_CONST_GENERIC_PATCH
	$(APPLY_PATCHES) $(@D) $(BR2_EXTERNAL_DCENTOS_PATH)/patches/host-dtc \*.patch
endef
HOST_DTC_POST_PATCH_HOOKS += DCENTOS_HOST_DTC_CONST_GENERIC_PATCH
endif

# Backport upstream UBI parser fixes to the pinned target environment library.
ifeq ($(LIBUBOOTENV_VERSION),0.3.6)
define DCENTOS_LIBUBOOTENV_UBI_BOUNDS_PATCH
	$(APPLY_PATCHES) $(@D) $(BR2_EXTERNAL_DCENTOS_PATH)/patches/libubootenv \*.patch
endef
LIBUBOOTENV_POST_PATCH_HOOKS += DCENTOS_LIBUBOOTENV_UBI_BOUNDS_PATCH
endif
