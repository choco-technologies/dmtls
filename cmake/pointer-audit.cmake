find_package(Python3 REQUIRED COMPONENTS Interpreter)
function(dmtls_audit_module target)
    if(DMOD_USE_RELDYN)
        # DMOD emits and loads a relocation table for these targets.
        return()
    endif()

    if(DMOD_ARCH MATCHES "^aarch64")
        # Module load addresses need not be page-aligned. Use PC-relative
        # addressing instead of ADRP and its page-relative low bits.
        target_compile_options(${target} PRIVATE -mcmodel=tiny)
    endif()

    # Metadata is checked at build time and excluded from the binary by objcopy.
    target_link_options(${target} PRIVATE -Wl,--emit-relocs,--no-relax)
    set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS
        ${PROJECT_SOURCE_DIR}/scripts/check_dmod_pointers.py)
    add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_dmod_pointers.py
            $<TARGET_FILE:${target}> ${DMOD_DMF_DIR}/${target}.dmf
        COMMENT "Checking compatibility with the existing DMOD GOT loader" VERBATIM)
endfunction()
