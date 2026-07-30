import hashlib
import pefile

# === COMPREHENSIVE MONKEY-PATCH FOR PEFILE ===
def _patch_pefile():
    """Patch pefile to handle missing attributes and edge cases"""
    
    # Fix 1: Add missing next_section_virtual_address property
    if not hasattr(pefile.SectionStructure, 'next_section_virtual_address'):
        pefile.SectionStructure.next_section_virtual_address = property(
            lambda self: self.VirtualAddress + self.Misc_VirtualSize
        )
    
    # Fix 2: Wrap PE.__init__ to catch header attribute errors
    original_init = pefile.PE.__init__
    
    def patched_init(self, *args, **kwargs):
        try:
            original_init(self, *args, **kwargs)
        except AttributeError:
            pass
        
        # Ensure header attribute exists
        if not hasattr(self, 'header'):
            self.header = self.FILE_HEADER if hasattr(self, 'FILE_HEADER') else None

    pefile.PE.__init__ = patched_init

_patch_pefile()
# === END MONKEY-PATCH ===


def calculate_entropy(data):
    """Calculate Shannon entropy of binary data"""
    if not data or len(data) == 0:
        return 0.0
    
    import math
    byte_counts = {}
    for byte in data:
        byte_counts[byte] = byte_counts.get(byte, 0) + 1
    
    entropy = 0.0
    for count in byte_counts.values():
        probability = count / len(data)
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    return entropy


def convert(data: bytearray, filename: str):
    pe = None
    features = {}
    
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as e:
        print(f"Warning: Could not parse PE file {filename}: {e}")
        import traceback
        traceback.print_exc()
        with open("./errors.pe.txt", "a") as f:
            f.write(f"{filename}: {str(e)}\n")
        return 'None'
    
    features['file_metadata'] = {
        'filename': filename,
        'size': len(data),
        'is_dll': bool(pe.FILE_HEADER.Characteristics & 0x2000),
        'is_executable': bool(pe.FILE_HEADER.Characteristics & 0x0002),
        'is_64bit': pe.FILE_HEADER.Machine == 0x8664,
    }
    
    features['file_hashes'] = {
        'md5': hashlib.md5(data).hexdigest(),
        'sha1': hashlib.sha1(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
    }
    
    features['dos_header'] = {
        'magic': pe.DOS_HEADER.e_magic,
        'lfanew': pe.DOS_HEADER.e_lfanew,
    }
    
    header = pe.FILE_HEADER
    features['pe_header'] = {
        'machine': header.Machine,
        'number_of_sections': header.NumberOfSections,
        'timestamp': header.TimeDateStamp,
        'pointer_to_symbol_table': header.PointerToSymbolTable,
        'number_of_symbols': header.NumberOfSymbols,
        'size_of_optional_header': header.SizeOfOptionalHeader,
        'characteristics': header.Characteristics,
    }
    
    opt_header = pe.OPTIONAL_HEADER
    features['optional_header'] = {
        'magic': opt_header.Magic,
        'major_linker_version': opt_header.MajorLinkerVersion,
        'minor_linker_version': opt_header.MinorLinkerVersion,
        'size_of_code': opt_header.SizeOfCode,
        'size_of_initialized_data': opt_header.SizeOfInitializedData,
        'size_of_uninitialized_data': opt_header.SizeOfUninitializedData,
        'address_of_entry_point': opt_header.AddressOfEntryPoint,
        'base_of_code': opt_header.BaseOfCode,
        'image_base': opt_header.ImageBase,
        'section_alignment': opt_header.SectionAlignment,
        'file_alignment': opt_header.FileAlignment,
        'major_operating_system_version': opt_header.MajorOperatingSystemVersion,
        'minor_operating_system_version': opt_header.MinorOperatingSystemVersion,
        'size_of_image': opt_header.SizeOfImage,
        'size_of_headers': opt_header.SizeOfHeaders,
        'checksum': opt_header.CheckSum,
        'subsystem': opt_header.Subsystem,
        'dll_characteristics': opt_header.DllCharacteristics,
    }
    
    sections = []
    for section in pe.sections:
        sections.append({
            'name': section.Name.rstrip(b'\x00').decode('ascii', errors='ignore'),
            'virtual_size': section.Misc_VirtualSize,
            'virtual_address': section.VirtualAddress,
            'size_of_raw_data': section.SizeOfRawData,
            'pointer_to_raw_data': section.PointerToRawData,
            'characteristics': section.Characteristics,
            'entropy': calculate_entropy(
                data[section.PointerToRawData:section.PointerToRawData + section.SizeOfRawData]
            ) if section.SizeOfRawData > 0 else 0,
        })
    features['sections'] = sections
    
    imports = {}
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for dll in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = dll.dll.decode('ascii', errors='ignore')
            imports[dll_name] = []
            for imp in dll.imports:
                if imp.name:
                    imports[dll_name].append(imp.name.decode('ascii', errors='ignore'))
    features['imports'] = imports
    
    exports = []
    if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exports.append({
                    'name': exp.name.decode('ascii', errors='ignore'),
                    'ordinal': exp.ordinal,
                    'address': exp.address,
                })
    features['exports'] = exports
    
    resources = {
        'has_resources': False,
        'resource_types': [],
        'version_info': {}
    }
    if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
        resources['has_resources'] = True
        try:
            for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                resources['resource_types'].append(entry.struct.Id)
        except:
            pass
        
        try:
            if hasattr(pe, 'VS_FIXEDFILEINFO'):
                resources['version_info'] = {
                    'fixed_file_info': str(pe.VS_FIXEDFILEINFO)
                }
        except:
            pass
    
    features['resources'] = resources
    
    strings = {
        'ascii_strings': [],
        'unicode_strings': [],
        'suspicious_strings': []
    }
    
    features['strings'] = strings

    debug_info = {
        'has_debug_directory': False,
        'debug_entries': []
    }
    if hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'):
        debug_info['has_debug_directory'] = True
        try:
            for entry in pe.DIRECTORY_ENTRY_DEBUG:
                debug_info['debug_entries'].append({
                    'type': entry.struct.Type,
                    'size': entry.struct.SizeOfData,
                    'address': entry.struct.AddressOfRawData,
                })
        except:
            pass
    features['debug_info'] = debug_info

    reloc_info = {
        'has_reloc_directory': False,
        'relocation_size': 0
    }
    if hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
        reloc_info['has_reloc_directory'] = True
        reloc_info['relocation_size'] = len(pe.DIRECTORY_ENTRY_BASERELOC)
    
    features['relocation_info'] = reloc_info

    tls_info = {
        'has_tls': False,
        'tls_callbacks': 0
    }
    if hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
        tls_info['has_tls'] = True
        try:
            tls_info['tls_callbacks'] = len(pe.DIRECTORY_ENTRY_TLS.callbacks)
        except:
            pass
    
    features['tls_info'] = tls_info
    return features