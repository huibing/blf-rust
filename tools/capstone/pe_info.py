import pefile, sys
p = r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll"
pe = pefile.PE(p, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
                                       pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                                       pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE'],
                                       pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DEBUG'],
                                       pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG']])
print("Machine 0x%x"%pe.FILE_HEADER.Machine, "TimeDateStamp", pe.FILE_HEADER.TimeDateStamp)
print("ImageBase 0x%x"%pe.OPTIONAL_HEADER.ImageBase, "EntryPoint 0x%x"%pe.OPTIONAL_HEADER.AddressOfEntryPoint)
print("DllCharacteristics 0x%x"%pe.OPTIONAL_HEADER.DllCharacteristics)
print("\nSECTIONS")
for s in pe.sections:
    print("  %-8s VA=%08x VSize=%08x Raw=%08x RSize=%08x Char=%08x" % (s.Name.rstrip(b'\0').decode(errors='replace'), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
print("\nEXPORTS")
for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    print("  ord=%4d rva=%08x  %s" % (e.ordinal, e.address, (e.name or b'').decode()))
print("\nIMPORTS")
if hasattr(pe,'DIRECTORY_ENTRY_IMPORT'):
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        print("  ", d.dll.decode())
        for imp in d.imports:
            print("      %-40s %s" % (imp.name.decode() if imp.name else "ord#%d"%imp.ordinal, ("0x%x"%imp.address)))
