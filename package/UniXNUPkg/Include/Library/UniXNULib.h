/** @file
  UniXNU boot manager core.

  Both the UEFI application and the DXE driver builds are thin wrappers around
  UniXNURun(); everything else lives in UniXNULib.

  Copyright (c) 2026, UniXNU contributors. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef UNIXNU_LIB_H_
#define UNIXNU_LIB_H_

#include <Uefi.h>

typedef enum {
  ///
  /// Started as an ordinary UEFI application (from a disk, the shell, a
  /// firmware boot option...).
  ///
  UniXNUHostApplication,
  ///
  /// Started by the platform BDS through the boot option the DXE driver
  /// registered for itself.
  ///
  UniXNUHostFirmware
} UNIXNU_HOST;

/**
  Run the boot manager: locate and parse the configuration, inject drivers,
  show the menu and start the selected entry.

  @param[in] ImageHandle  Image handle of the running UniXNU image.
  @param[in] Host         How this image was started.

  @retval EFI_SUCCESS   The user chose to leave UniXNU.
  @retval EFI_ABORTED   Nothing could be booted.
  @retval other         Error from the boot path.
**/
EFI_STATUS
EFIAPI
UniXNURun (
  IN EFI_HANDLE      ImageHandle,
  IN UNIXNU_HOST  Host
  );

/**
  Paint cumulative top-edge handoff blocks for hardware bring-up.

  Stage 1 is the UniXNU application entry, stage 2 is UniXNUBootEntry(),
  stage 3 is a valid loader protocol, and stage 4 is immediately before
  Loader->Boot().
**/
VOID
EFIAPI
UniXNUHandoffProbe (
  IN UINTN  Stage
  );

/**
  Paint cumulative bottom-edge blocks for the payload-discovery chain.

  Stage 1 is the SEC entry-argument HOB, stage 2 is a readable FDT, stage 3 is
  a non-empty /chosen initrd range, stage 4 is the matched ramdisk BlockIo
  handles, including partition children whose DevicePath inherits the vendor
  node, and stage 5 is a successful SimpleFileSystem query on any matching
  handle. The first uncompleted stage is marked red; later stages remain dark
  gray.
**/
EFI_HANDLE
EFIAPI
UniXNUPayloadProbe (
  VOID
  );

VOID
EFIAPI
UniXNUPayloadProbeNotice (
  OUT CHAR8  *Notice,
  IN  UINTN  NoticeSize
  );

#endif
