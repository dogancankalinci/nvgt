vcpkg_check_linkage(ONLY_STATIC_LIBRARY)

# ALTERED: vcpkg's own port downloads the v1.0.0 tag from Bitbucket (vcpkg_from_bitbucket), which answers 410 Gone for this repository
# now, so no machine without the package in its binary cache could build it. The two sources the build uses are kept in src/ instead:
# pffft.c and pffft.h of that tag (jpommier/pffft commit 02fe7715a5bf8bfd914681c53429600f94e0f536), byte for byte, as Software Heritage
# archived the repository (git blobs ad905fd90a2f1d646e1878ebdf9f9d3a65743318 and 7f62206354db0677830e887a5082228fb888034b, the same
# pffft.c this port's patch was made against). The rest is vcpkg's port as it was.
set(SOURCE_PATH "${CURRENT_BUILDTREES_DIR}/src/pffft-${VERSION}")
file(REMOVE_RECURSE "${SOURCE_PATH}")
file(MAKE_DIRECTORY "${SOURCE_PATH}")
file(COPY "${CMAKE_CURRENT_LIST_DIR}/src/pffft.c" "${CMAKE_CURRENT_LIST_DIR}/src/pffft.h" DESTINATION "${SOURCE_PATH}")
z_vcpkg_apply_patches(
    SOURCE_PATH "${SOURCE_PATH}"
    PATCHES
        fix-invalid-command.patch
)

file(COPY "${CMAKE_CURRENT_LIST_DIR}/CMakeLists.txt" DESTINATION "${SOURCE_PATH}")

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS_DEBUG
        -DDISABLE_INSTALL_HEADERS=ON
)

vcpkg_cmake_install()
vcpkg_cmake_config_fixup()

file(COPY "${CMAKE_CURRENT_LIST_DIR}/copyright" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
