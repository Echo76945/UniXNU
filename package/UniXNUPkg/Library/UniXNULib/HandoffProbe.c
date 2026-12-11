/** @file
  Persistent display probes for the UniXNU-to-DarwinBoot handoff and the
  Mu-Silicium to UniXNU payload handoff.

  Copyright (c) 2026, UniXNU contributors. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "Internal.h"

#include <Pi/PiBootMode.h>
#include <Pi/PiHob.h>
#include <Library/FdtLib.h>
#include <Library/HobLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DiskIo.h>

#define HANDOFF_PROBE_COUNT            4
#define HANDOFF_PROBE_ENTRY_SETTLE_US  5000000
#define HANDOFF_PROBE_SETTLE_US        250000

#define PAYLOAD_PROBE_COUNT            5
#define PAYLOAD_PROBE_SETTLE_US        250000
#define PAYLOAD_PROBE_BOOT_SECTOR_BYTES 512
#define PAYLOAD_PROBE_MAX_IO_ALIGN     4096
#define PAYLOAD_PROBE_MAX_BYTES        (2ULL * 1024 * 1024 * 1024)
#define PAYLOAD_PROBE_CONNECT_PASSES   3

#define CONFIG_PROBE_COUNT             10
#define CONFIG_PROBE_SETTLE_US         250000

STATIC CONST EFI_GUID  mEntryArgHobGuid = {
  0xDAEE82E6, 0x8090, 0x4E72, { 0xBF, 0xB9, 0x78, 0xC1, 0x3C, 0xD4, 0xE3, 0x59 }
};

STATIC CONST EFI_GUID  mRamDiskVendorGuid = {
  0xA9C6827C, 0x1BD8, 0x410C, { 0x88, 0x5A, 0xC4, 0x65, 0x00, 0xF7, 0xD8, 0x36 }
};

STATIC BOOLEAN  mConfigProbeSeen;
STATIC BOOLEAN  mConfigProbeSuccess;
STATIC UINTN    mConfigProbeStage;
STATIC CHAR8    mPayloadProbeNotice[96];

STATIC
UINT64
PayloadProbeReadCells (
  IN CONST VOID  *Data,
  IN UINT32      Cells
  )
{
  if (Cells == 2) {
    return Fdt64ToCpu (ReadUnaligned64 (Data));
  }

  return Fdt32ToCpu (ReadUnaligned32 (Data));
}

STATIC
BOOLEAN
PayloadProbeInitrdRange (
  IN  CONST VOID  *Fdt,
  OUT UINT64      *Start,
  OUT UINT64      *End
  )
{
  INT32       Chosen;
  CONST VOID  *StartProp;
  CONST VOID  *EndProp;
  INT32       StartLength;
  INT32       EndLength;

  Chosen = FdtPathOffset (Fdt, "/chosen");
  if (Chosen < 0) {
    return FALSE;
  }

  StartProp = FdtGetProp (Fdt, Chosen, "linux,initrd-start", &StartLength);
  EndProp   = FdtGetProp (Fdt, Chosen, "linux,initrd-end", &EndLength);
  if ((StartProp == NULL) || (EndProp == NULL) ||
      ((StartLength != 4) && (StartLength != 8)) ||
      ((EndLength != 4) && (EndLength != 8)))
  {
    return FALSE;
  }

  *Start = PayloadProbeReadCells (StartProp, StartLength / 4);
  *End   = PayloadProbeReadCells (EndProp, EndLength / 4);
  return (*End > *Start) &&
         ((*End - *Start) >= 512) &&
         ((*End - *Start) <= PAYLOAD_PROBE_MAX_BYTES);
}

STATIC
BOOLEAN
PayloadProbeDevicePath (
  IN CONST EFI_DEVICE_PATH_PROTOCOL  *Path
  )
{
  if (Path == NULL) {
    return FALSE;
  }

  while (!IsDevicePathEnd (Path)) {
    if (DevicePathNodeLength (Path) < sizeof (EFI_DEVICE_PATH_PROTOCOL)) {
      return FALSE;
    }

    if ((DevicePathType (Path) == HARDWARE_DEVICE_PATH) &&
        (DevicePathSubType (Path) == HW_VENDOR_DP) &&
        (DevicePathNodeLength (Path) >= sizeof (VENDOR_DEVICE_PATH)) &&
        CompareGuid (&((CONST VENDOR_DEVICE_PATH *)Path)->Guid, &mRamDiskVendorGuid))
    {
      return TRUE;
    }

    Path = NextDevicePathNode (Path);
  }

  return FALSE;
}

STATIC
VOID
PayloadProbeUpdateNotice (
  OUT CHAR8      *Notice,
  IN  UINTN      NoticeSize,
  IN  UINTN      RamDiskHandleCount,
  IN  UINTN      LogicalPartitionCount,
  IN  UINTN      ConnectPassCount,
  IN  EFI_STATUS ConnectStatus,
  IN  EFI_STATUS DiskIoStatus,
  IN  EFI_STATUS ReadStatus,
  IN  EFI_STATUS FileSystemStatus,
  IN  UINT64     LastBlock,
  IN  UINT64     InitrdStart,
  IN  UINT64     InitrdBytes,
  IN  UINT16     BpbBytesPerSector,
  IN  UINT32     BpbTotalSectors,
  IN  UINT16     BpbSignature
  )
{
  if (Notice == NULL || NoticeSize == 0) {
    return;
  }

  AsciiSPrint (
    Notice,
    NoticeSize,
    "h%up%un%u c%x d%xr%x s%x L=%lx i%lx+%lx f%u/%x/%x",
    (UINT32)RamDiskHandleCount,
    (UINT32)LogicalPartitionCount,
    (UINT32)ConnectPassCount,
    (UINT32)ConnectStatus,
    (UINT32)DiskIoStatus,
    (UINT32)ReadStatus,
    (UINT32)FileSystemStatus,
    LastBlock,
    InitrdStart,
    InitrdBytes,
    BpbBytesPerSector,
    BpbTotalSectors,
    BpbSignature
    );
}

STATIC
EFI_STATUS
PayloadProbeFindRamDiskFileSystem (
  OUT EFI_HANDLE                       *FileSystemHandle,
  OUT UINTN                            *HandleCount,
  OUT UINTN                            *RamDiskHandleCount,
  OUT UINTN                            *LogicalPartitionCount,
  OUT UINTN                            *ConnectPassCount,
  OUT EFI_STATUS                       *ConnectStatus,
  OUT EFI_STATUS                       *DiskIoStatus,
  OUT EFI_STATUS                       *ReadStatus,
  OUT EFI_STATUS                       *FileSystemStatus,
  OUT UINT32                           *BlockSize,
  OUT UINT32                           *IoAlign,
  OUT UINT64                           *LastBlock,
  OUT UINT16                           *BpbBytesPerSector,
  OUT UINT8                            *BpbSectorsPerCluster,
  OUT UINT32                           *BpbTotalSectors,
  OUT UINT32                           *BpbSectorsPerFat,
  OUT UINT16                           *BpbSignature,
  OUT EFI_HANDLE                       *RamDiskHandle,
  OUT EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  **FileSystem
  )
{
  EFI_DEVICE_PATH_PROTOCOL  *Path;
  EFI_HANDLE                *Handles;
  EFI_BLOCK_IO_PROTOCOL     *BlockIo;
  EFI_DISK_IO_PROTOCOL      *DiskIo;
  UINT8                     *BootSector;
  VOID                      *BootSectorAllocation;
  EFI_STATUS                Status;
  UINTN                     Index;
  UINTN                     Pass;
  UINTN                     Alignment;

  *FileSystemHandle      = NULL;
  *HandleCount           = 0;
  *RamDiskHandleCount    = 0;
  *LogicalPartitionCount = 0;
  *ConnectPassCount      = 0;
  *ConnectStatus         = EFI_NOT_READY;
  *DiskIoStatus          = EFI_NOT_FOUND;
  *ReadStatus            = EFI_NOT_READY;
  *FileSystemStatus      = EFI_NOT_FOUND;
  *BlockSize             = 0;
  *IoAlign               = 0;
  *LastBlock             = 0;
  *BpbBytesPerSector     = 0;
  *BpbSectorsPerCluster  = 0;
  *BpbTotalSectors       = 0;
  *BpbSectorsPerFat      = 0;
  *BpbSignature          = 0;
  *RamDiskHandle         = NULL;
  *FileSystem            = NULL;
  BootSector             = NULL;
  BootSectorAllocation   = NULL;

  for (Pass = 0; Pass < PAYLOAD_PROBE_CONNECT_PASSES; Pass++) {
    Handles = NULL;
    *HandleCount = 0;
    Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &gEfiBlockIoProtocolGuid,
                  NULL,
                  HandleCount,
                  &Handles
                  );
    if (EFI_ERROR (Status)) {
      return Status;
    }

    *ConnectPassCount = Pass + 1;
    *RamDiskHandleCount = 0;
    *LogicalPartitionCount = 0;
    for (Index = 0; Index < *HandleCount; Index++) {
      Path = NULL;
      if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiDevicePathProtocolGuid, (VOID **)&Path)) &&
          PayloadProbeDevicePath (Path))
      {
        (*RamDiskHandleCount)++;
        BlockIo = NULL;
        if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiBlockIoProtocolGuid, (VOID **)&BlockIo)) &&
            (BlockIo != NULL) && (BlockIo->Media != NULL) && BlockIo->Media->LogicalPartition)
        {
          (*LogicalPartitionCount)++;
        }

        if ((BlockIo != NULL) && (BlockIo->Media != NULL) && !BlockIo->Media->LogicalPartition &&
            ((*RamDiskHandle == NULL) || ((*RamDiskHandle == Handles[Index]) && EFI_ERROR (*ReadStatus)))) {
          *RamDiskHandle = Handles[Index];
          *BlockSize = BlockIo->Media->BlockSize;
          *IoAlign = BlockIo->Media->IoAlign;
          *LastBlock = BlockIo->Media->LastBlock;
          DiskIo = NULL;
          *DiskIoStatus = gBS->HandleProtocol (
                            Handles[Index],
                            &gEfiDiskIoProtocolGuid,
                            (VOID **)&DiskIo
                            );
          if (!EFI_ERROR (*DiskIoStatus) && (DiskIo != NULL) && (BlockIo->Media->BlockSize != 0)) {
            Alignment = MAX (BlockIo->Media->IoAlign, 1U);
            if ((Alignment > PAYLOAD_PROBE_MAX_IO_ALIGN) ||
                ((Alignment & (Alignment - 1)) != 0))
            {
              *ReadStatus = EFI_UNSUPPORTED;
            } else {
              BootSectorAllocation = AllocatePool (
                                       PAYLOAD_PROBE_BOOT_SECTOR_BYTES + Alignment - 1
                                       );
              if (BootSectorAllocation != NULL) {
                BootSector = (UINT8 *)(((UINTN)BootSectorAllocation +
                                        Alignment - 1) &
                                       ~((UINTN)Alignment - 1));
              }

              if (BootSector == NULL) {
                *ReadStatus = EFI_OUT_OF_RESOURCES;
              } else {
                *ReadStatus = DiskIo->ReadDisk (
                                DiskIo,
                                BlockIo->Media->MediaId,
                                0,
                                PAYLOAD_PROBE_BOOT_SECTOR_BYTES,
                                BootSector
                                );
                if (!EFI_ERROR (*ReadStatus)) {
                  *BpbBytesPerSector    = ReadUnaligned16 ((CONST UINT16 *)(BootSector + 11));
                  *BpbSectorsPerCluster = BootSector[13];
                  *BpbTotalSectors      = ReadUnaligned16 ((CONST UINT16 *)(BootSector + 19));
                  if (*BpbTotalSectors == 0) {
                    *BpbTotalSectors = ReadUnaligned32 ((CONST UINT32 *)(BootSector + 32));
                  }
                  *BpbSectorsPerFat     = ReadUnaligned32 ((CONST UINT32 *)(BootSector + 36));
                  *BpbSignature         = ReadUnaligned16 ((CONST UINT16 *)(BootSector + 510));
                }
              }

              if (BootSectorAllocation != NULL) {
                FreePool (BootSectorAllocation);
              }

              BootSectorAllocation = NULL;
              BootSector = NULL;
            }
          }
        }

        *FileSystemStatus = gBS->HandleProtocol (
                              Handles[Index],
                              &gEfiSimpleFileSystemProtocolGuid,
                              (VOID **)FileSystem
                              );
        if (!EFI_ERROR (*FileSystemStatus)) {
          *FileSystemHandle = Handles[Index];
          FreePool (Handles);
          return EFI_SUCCESS;
        }

        if (Pass + 1 < PAYLOAD_PROBE_CONNECT_PASSES) {
          *ConnectStatus = gBS->ConnectController (Handles[Index], NULL, NULL, TRUE);
        }
      }
    }

    FreePool (Handles);
    if (*RamDiskHandleCount == 0) {
      break;
    }
  }

  return EFI_SUCCESS;
}

VOID
EFIAPI
UniXNUPayloadProbeNotice (
  OUT CHAR8  *Notice,
  IN  UINTN  NoticeSize
  )
{
  if ((Notice != NULL) && (NoticeSize != 0)) {
    AsciiStrCpyS (Notice, NoticeSize, mPayloadProbeNotice);
  }
}

STATIC
VOID
PaintPayloadProbe (
  IN UINTN    Stage,
  IN BOOLEAN  Failed
  )
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL     *Gop;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL    Colour;
  EFI_STATUS                       Status;
  UINT32                           BarHeight;
  UINT32                           BlockEnd;
  UINT32                           BlockStart;
  UINT32                           BlockWidth;
  UINT32                           Gap;
  UINT32                           Height;
  UINT32                           Index;
  UINT32                           Width;
  UINT32                           Y;

  if (Stage > PAYLOAD_PROBE_COUNT) {
    return;
  }

  Gop    = NULL;
  Status = EFI_NOT_FOUND;
  if (gST->ConsoleOutHandle != NULL) {
    Status = gBS->HandleProtocol (
                    gST->ConsoleOutHandle,
                    &gEfiGraphicsOutputProtocolGuid,
                    (VOID **)&Gop
                    );
  }

  if (EFI_ERROR (Status)) {
    Status = gBS->LocateProtocol (
                    &gEfiGraphicsOutputProtocolGuid,
                    NULL,
                    (VOID **)&Gop
                    );
  }

  if (EFI_ERROR (Status) ||
      (Gop == NULL) ||
      (Gop->Mode == NULL) ||
      (Gop->Mode->Info == NULL))
  {
    return;
  }

  Width  = Gop->Mode->Info->HorizontalResolution;
  Height = Gop->Mode->Info->VerticalResolution;
  if ((Width < PAYLOAD_PROBE_COUNT * 4) || (Height < 128)) {
    return;
  }

  BarHeight  = Height / 64;
  BarHeight  = MAX (BarHeight, 24U);
  BlockWidth = Width / PAYLOAD_PROBE_COUNT;
  Gap        = Width / 256;
  Y          = Height - BarHeight;

  for (Index = 0; Index < PAYLOAD_PROBE_COUNT; Index++) {
    BlockStart = Index * BlockWidth + Gap / 2;
    BlockEnd   = (Index + 1) * BlockWidth - Gap / 2;
    if (Index + 1 == PAYLOAD_PROBE_COUNT) {
      BlockEnd = Width;
    }

    if (Index < Stage) {
      Colour.Red      = 0x00;
      Colour.Green    = 0xFF;
      Colour.Blue     = 0x00;
      Colour.Reserved = 0x00;
    } else if ((Index == Stage) && Failed) {
      Colour.Red      = 0xFF;
      Colour.Green    = 0x00;
      Colour.Blue     = 0x00;
      Colour.Reserved = 0x00;
    } else {
      Colour.Red      = 0x20;
      Colour.Green    = 0x20;
      Colour.Blue     = 0x20;
      Colour.Reserved = 0x00;
    }

    Status = Gop->Blt (
                    Gop,
                    &Colour,
                    EfiBltVideoFill,
                    0,
                    0,
                    BlockStart,
                    Y,
                    BlockEnd - BlockStart,
                    BarHeight,
                    0
                    );
    if (EFI_ERROR (Status)) {
      return;
    }
  }

  gBS->Stall (PAYLOAD_PROBE_SETTLE_US);
}

STATIC
VOID
PaintConfigProbe (
  VOID
  )
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL     *Gop;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL    Colour;
  EFI_STATUS                       Status;
  UINT32                           BarHeight;
  UINT32                           BlockEnd;
  UINT32                           BlockStart;
  UINT32                           BlockWidth;
  UINT32                           Gap;
  UINT32                           Height;
  UINT32                           Index;
  UINT32                           Width;
  UINT32                           Y;

  if (!mConfigProbeSeen) {
    return;
  }

  Gop    = NULL;
  Status = EFI_NOT_FOUND;
  if (gST->ConsoleOutHandle != NULL) {
    Status = gBS->HandleProtocol (
                    gST->ConsoleOutHandle,
                    &gEfiGraphicsOutputProtocolGuid,
                    (VOID **)&Gop
                    );
  }

  if (EFI_ERROR (Status)) {
    Status = gBS->LocateProtocol (
                    &gEfiGraphicsOutputProtocolGuid,
                    NULL,
                    (VOID **)&Gop
                    );
  }

  if (EFI_ERROR (Status) ||
      (Gop == NULL) ||
      (Gop->Mode == NULL) ||
      (Gop->Mode->Info == NULL))
  {
    return;
  }

  Width  = Gop->Mode->Info->HorizontalResolution;
  Height = Gop->Mode->Info->VerticalResolution;
  if ((Width < CONFIG_PROBE_COUNT * 4) || (Height < 128)) {
    return;
  }

  BarHeight  = MAX (Height / 64, 24U);
  BlockWidth = Width / CONFIG_PROBE_COUNT;
  Gap        = MAX (Height / 256, 4U);
  Y          = Height / 16 + Gap;
  if ((Y + BarHeight) >= Height) {
    return;
  }

  for (Index = 0; Index < CONFIG_PROBE_COUNT; Index++) {
    BlockStart = Index * BlockWidth + Gap / 2;
    BlockEnd   = (Index + 1) * BlockWidth - Gap / 2;
    if (Index + 1 == CONFIG_PROBE_COUNT) {
      BlockEnd = Width;
    }

    if ((Index + 1 < mConfigProbeStage) ||
        ((Index + 1 == mConfigProbeStage) && mConfigProbeSuccess))
    {
      Colour.Red      = 0x00;
      Colour.Green    = 0xFF;
      Colour.Blue     = 0x00;
      Colour.Reserved = 0x00;
    } else if ((Index + 1 == mConfigProbeStage) && !mConfigProbeSuccess) {
      Colour.Red      = 0xFF;
      Colour.Green    = 0x00;
      Colour.Blue     = 0x00;
      Colour.Reserved = 0x00;
    } else {
      Colour.Red      = 0x20;
      Colour.Green    = 0x20;
      Colour.Blue     = 0x20;
      Colour.Reserved = 0x00;
    }

    Status = Gop->Blt (
                    Gop,
                    &Colour,
                    EfiBltVideoFill,
                    0,
                    0,
                    BlockStart,
                    Y,
                    BlockEnd - BlockStart,
                    BarHeight,
                    0
                    );
    if (EFI_ERROR (Status)) {
      return;
    }
  }
}

VOID
EFIAPI
UniXNUConfigProbe (
  IN UINTN    Stage,
  IN BOOLEAN  Success
  )
{
  if ((Stage < 1) || (Stage > CONFIG_PROBE_COUNT)) {
    return;
  }

  mConfigProbeSeen    = TRUE;
  mConfigProbeSuccess = Success;
  mConfigProbeStage   = Stage;
  UniXNULog (
    "config probe: stage %u/%u %a",
    (UINT32)Stage,
    CONFIG_PROBE_COUNT,
    Success ? "pass" : "fail"
    );
  PaintConfigProbe ();
  gBS->Stall (CONFIG_PROBE_SETTLE_US);
}

VOID
EFIAPI
UniXNUHandoffProbe (
  IN UINTN  Stage
  )
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL     *Gop;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL    Colour;
  EFI_STATUS                       Status;
  UINT32                           BarHeight;
  UINT32                           BlockEnd;
  UINT32                           BlockStart;
  UINT32                           BlockWidth;
  UINT32                           Gap;
  UINT32                           Height;
  UINT32                           Index;
  UINT32                           Width;

  if ((Stage < 1) || (Stage > HANDOFF_PROBE_COUNT)) {
    return;
  }

  Gop    = NULL;
  Status = EFI_NOT_FOUND;
  if (gST->ConsoleOutHandle != NULL) {
    Status = gBS->HandleProtocol (
                    gST->ConsoleOutHandle,
                    &gEfiGraphicsOutputProtocolGuid,
                    (VOID **)&Gop
                    );
  }

  if (EFI_ERROR (Status)) {
    Status = gBS->LocateProtocol (
                    &gEfiGraphicsOutputProtocolGuid,
                    NULL,
                    (VOID **)&Gop
                    );
  }

  if (EFI_ERROR (Status) ||
      (Gop == NULL) ||
      (Gop->Mode == NULL) ||
      (Gop->Mode->Info == NULL))
  {
    return;
  }

  Width  = Gop->Mode->Info->HorizontalResolution;
  Height = Gop->Mode->Info->VerticalResolution;
  if ((Width < HANDOFF_PROBE_COUNT * 4) || (Height < 16)) {
    return;
  }

  BarHeight  = Height / 16;
  BlockWidth = Width / HANDOFF_PROBE_COUNT;
  Gap        = Width / 256;

  for (Index = 0; Index < HANDOFF_PROBE_COUNT; Index++) {
    BlockStart = Index * BlockWidth + Gap / 2;
    BlockEnd   = (Index + 1) * BlockWidth - Gap / 2;
    if (Index + 1 == HANDOFF_PROBE_COUNT) {
      BlockEnd = Width;
    }

    if (Index < Stage) {
      Colour.Red      = 0x00;
      Colour.Green    = 0xFF;
      Colour.Blue     = 0x00;
      Colour.Reserved = 0x00;
    } else {
      Colour.Red      = 0x20;
      Colour.Green    = 0x20;
      Colour.Blue     = 0x20;
      Colour.Reserved = 0x00;
    }

    Status = Gop->Blt (
                    Gop,
                    &Colour,
                    EfiBltVideoFill,
                    0,
                    0,
                    BlockStart,
                    0,
                    BlockEnd - BlockStart,
                    BarHeight,
                    0
                    );
    if (EFI_ERROR (Status)) {
      return;
    }
  }

  PaintConfigProbe ();
  if (Stage == 1) {
    gBS->Stall (HANDOFF_PROBE_ENTRY_SETTLE_US);
  } else {
    gBS->Stall (HANDOFF_PROBE_SETTLE_US);
  }
}

/**
  Paint cumulative payload-chain blocks along the bottom edge after
  ConnectController() has run.

  The stages are the SEC entry-argument HOB, a readable FDT, a non-empty
  /chosen initrd range, the matched UniXNURamDiskDxe BlockIo handle, and a
  successful SimpleFileSystem HandleProtocol query on that same handle.
**/
EFI_HANDLE
EFIAPI
UniXNUPayloadProbe (
  VOID
  )
{
  EFI_HOB_GUID_TYPE               *Hob;
  EFI_HANDLE                      FileSystemHandle;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *FileSystem;
  EFI_STATUS                      BlockIoStatus;
  EFI_STATUS                      ConnectStatus;
  EFI_STATUS                      DiskIoStatus;
  EFI_STATUS                      ReadStatus;
  EFI_STATUS                      FileSystemStatus;
  UINT64                          Dtb;
  UINT64                          Start;
  UINT64                          End;
  UINTN                           HandleCount;
  UINTN                           LogicalPartitionCount;
  UINTN                           RamDiskHandleCount;
  UINTN                           ConnectPassCount;
  EFI_HANDLE                      RamDiskHandle;
  UINT32                          BlockSize;
  UINT32                          IoAlign;
  UINT64                          LastBlock;
  UINT16                          BpbBytesPerSector;
  UINT8                           BpbSectorsPerCluster;
  UINT32                          BpbTotalSectors;
  UINT32                          BpbSectorsPerFat;
  UINT16                          BpbSignature;
  UINTN                           Stage;

  Stage = 0;
  Dtb   = 0;
  Start = 0;
  End   = 0;
  FileSystemHandle = NULL;
  FileSystem       = NULL;
  BlockIoStatus    = EFI_NOT_FOUND;
  ConnectStatus    = EFI_NOT_READY;
  DiskIoStatus     = EFI_NOT_FOUND;
  ReadStatus       = EFI_NOT_READY;
  FileSystemStatus = EFI_NOT_FOUND;
  HandleCount      = 0;
  LogicalPartitionCount = 0;
  RamDiskHandleCount = 0;
  ConnectPassCount = 0;
  RamDiskHandle = NULL;
  BlockSize = 0;
  IoAlign = 0;
  LastBlock = 0;
  BpbBytesPerSector = 0;
  BpbSectorsPerCluster = 0;
  BpbTotalSectors = 0;
  BpbSectorsPerFat = 0;
  BpbSignature = 0;
  mPayloadProbeNotice[0] = '\0';
  Hob   = GetFirstGuidHob (&mEntryArgHobGuid);
  if ((Hob != NULL) && (GET_GUID_HOB_DATA_SIZE (Hob) >= sizeof (UINT64))) {
    Stage = 1;
    Dtb   = ReadUnaligned64 ((CONST UINT64 *)GET_GUID_HOB_DATA (Hob));
    if ((Dtb != 0) && ((Dtb & 3) == 0) &&
        (FdtCheckHeader ((VOID *)(UINTN)Dtb) == 0))
    {
      Stage = 2;
      if (PayloadProbeInitrdRange ((VOID *)(UINTN)Dtb, &Start, &End)) {
        Stage = 3;
        BlockIoStatus = PayloadProbeFindRamDiskFileSystem (
                          &FileSystemHandle,
                          &HandleCount,
                          &RamDiskHandleCount,
                          &LogicalPartitionCount,
                          &ConnectPassCount,
                          &ConnectStatus,
                          &DiskIoStatus,
                          &ReadStatus,
                          &FileSystemStatus,
                          &BlockSize,
                          &IoAlign,
                          &LastBlock,
                          &BpbBytesPerSector,
                          &BpbSectorsPerCluster,
                          &BpbTotalSectors,
                          &BpbSectorsPerFat,
                          &BpbSignature,
                          &RamDiskHandle,
                          &FileSystem
                          );
        if (!EFI_ERROR (BlockIoStatus) && (RamDiskHandleCount != 0)) {
          Stage = 4;
          if (FileSystemHandle != NULL) {
            Stage            = 5;
          }
        }
      }
    }
  }

  UniXNULog (
    "payload probe: stage %u/%u HOB=%u dtb=0x%lx initrd=0x%lx-0x%lx blockio=%r handles=%u ramdisks=%u logical=%u ramdisk=%p bs=%u align=%u last=%lu diskio=%r read=%r connect_passes=%u connect=%r sfs_handle=%p sfs=%r BPB bps=%u spc=%u total=%u fat=%u sig=%x",
    (UINT32)Stage,
    PAYLOAD_PROBE_COUNT,
    (Hob != NULL) ? 1U : 0U,
    Dtb,
    Start,
    End,
    BlockIoStatus,
    (UINT32)HandleCount,
    (UINT32)RamDiskHandleCount,
    (UINT32)LogicalPartitionCount,
    RamDiskHandle,
    BlockSize,
    IoAlign,
    LastBlock,
    DiskIoStatus,
    ReadStatus,
    (UINT32)ConnectPassCount,
    ConnectStatus,
    FileSystemHandle,
    FileSystemStatus,
    BpbBytesPerSector,
    BpbSectorsPerCluster,
    BpbTotalSectors,
    BpbSectorsPerFat,
    BpbSignature
    );
  if (Stage < PAYLOAD_PROBE_COUNT) {
    PayloadProbeUpdateNotice (
      mPayloadProbeNotice,
      sizeof (mPayloadProbeNotice),
      RamDiskHandleCount,
      LogicalPartitionCount,
      ConnectPassCount,
      ConnectStatus,
      DiskIoStatus,
      ReadStatus,
      FileSystemStatus,
      LastBlock,
      Start,
      (End > Start) ? End - Start : 0,
      BpbBytesPerSector,
      BpbTotalSectors,
      BpbSignature
      );
  }
  PaintPayloadProbe (Stage, (Stage < PAYLOAD_PROBE_COUNT));
  return FileSystemHandle;
}
