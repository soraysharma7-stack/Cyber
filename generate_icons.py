import os
import struct
import zlib

def make_png(width, height, r=103, g=223, b=154):
    # PNG signature
    sig = b'\x89PNG\r\n\x1a\n'
    
    # IHDR
    ihdr_data = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b'IHDR' + ihdr_data)
    ihdr = struct.pack('>I', len(ihdr_data)) + b'IHDR' + ihdr_data + struct.pack('>I', ihdr_crc)
    
    # Raw image data: filter byte (0) + RGB pixels per scanline
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type None
        for x in range(width):
            # Draw border and centered letter 'F' roughly or green shield
            if x < 2 or x >= width - 2 or y < 2 or y >= height - 2:
                raw.extend([32, 44, 41])
            else:
                raw.extend([r, g, b])
                
    compressed = zlib.compress(bytes(raw), 9)
    idat_crc = zlib.crc32(b'IDAT' + compressed)
    idat = struct.pack('>I', len(compressed)) + b'IDAT' + compressed + struct.pack('>I', idat_crc)
    
    # IEND
    iend_crc = zlib.crc32(b'IEND')
    iend = struct.pack('>I', 0) + b'IEND' + struct.pack('>I', iend_crc)
    
    return sig + ihdr + idat + iend

def make_ico(png_data, width=32, height=32):
    # ICO header: reserved(2) = 0, type(2) = 1 (icon), count(2) = 1
    header = struct.pack('<HHH', 0, 1, 1)
    # Entry: width(1), height(1), colorCount(1), reserved(1), planes(2), bpp(2), bytesInRes(4), imageOffset(4)
    w_byte = 0 if width >= 256 else width
    h_byte = 0 if height >= 256 else height
    offset = 6 + 16
    entry = struct.pack('<BBBBHHII', w_byte, h_byte, 0, 0, 1, 32, len(png_data), offset)
    return header + entry + png_data

def main():
    icons_dir = os.path.join("src-tauri", "icons")
    os.makedirs(icons_dir, exist_ok=True)
    
    png_32 = make_png(32, 32)
    with open(os.path.join(icons_dir, "32x32.png"), "wb") as f:
        f.write(png_32)
        
    png_128 = make_png(128, 128)
    with open(os.path.join(icons_dir, "128x128.png"), "wb") as f:
        f.write(png_128)
        
    png_256 = make_png(256, 256)
    with open(os.path.join(icons_dir, "128x128@2x.png"), "wb") as f:
        f.write(png_256)
        
    with open(os.path.join(icons_dir, "icon.png"), "wb") as f:
        f.write(png_256)
        
    ico = make_ico(png_32, 32, 32)
    with open(os.path.join(icons_dir, "icon.ico"), "wb") as f:
        f.write(ico)
        
    # Also write a dummy icon.icns if needed
    with open(os.path.join(icons_dir, "icon.icns"), "wb") as f:
        f.write(png_128)
        
    print("Successfully generated all Tauri icon assets in", icons_dir)

if __name__ == "__main__":
    main()
