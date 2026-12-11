package io.github.begdebekir.burp.uploadexposure;

import io.github.begdebekir.burp.common.Text;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.zip.CRC32;

/**
 * The harmless test files UploadExposure uploads: plain text, a 1x1 PNG or a 1x1 JPEG, each carrying a unique
 * content marker. Nothing here is executable. The content marker differs from the file name stem, so an upload
 * response that merely echoes the file name is never mistaken for the served file.
 */
public final class TestFiles {
    private TestFiles() {}

    public enum Kind {
        TEXT("txt", "text/plain"), PNG("png", "image/png"), JPEG("jpg", "image/jpeg");
        public final String ext;
        public final String contentType;
        Kind(String ext, String contentType) { this.ext = ext; this.contentType = contentType; }
    }

    /**
     * One test file. {@code stem} is the file name without extension, {@code marker} the unique string inside the
     * content, {@code exifMarker} (JPEG only, else null) the value of the EXIF Artist tag used by the metadata check.
     */
    public record TestFile(Kind kind, String stem, String marker, String exifMarker, byte[] content) {
        public String filename() { return stem + "." + kind.ext; }
        public String contentType() { return kind.contentType; }
        /** The content as an ISO-8859-1 string (byte-preserving), for splicing into a multipart body. */
        public String latin1() { return new String(content, StandardCharsets.ISO_8859_1); }
    }

    /** Picks the test file type closest to the original upload, so that type filters still accept it. */
    public static Kind kindFor(String originalFilename, String originalContentType) {
        String ext = Multipart.ext(originalFilename);
        String ct = originalContentType == null ? "" : originalContentType.toLowerCase(Locale.ROOT);
        if (ext.equals("jpg") || ext.equals("jpeg") || ct.contains("jpeg")) return Kind.JPEG;
        if (ext.equals("png") || ext.equals("gif") || ext.equals("webp") || ext.equals("bmp") || ct.startsWith("image/")) return Kind.PNG;
        return Kind.TEXT;
    }

    public static TestFile make(Kind kind) {
        String id = Text.rand(10);
        String stem = "ux" + id;
        String marker = "UXC" + Text.rand(14);
        return switch (kind) {
            case TEXT -> new TestFile(kind, stem, marker, null, text(marker));
            case PNG -> new TestFile(kind, stem, marker, null, png(marker));
            case JPEG -> new TestFile(kind, stem, marker, null, jpeg(marker, null));
        };
    }

    /** A JPEG whose EXIF Artist tag carries {@code exifMarker}; used by the metadata-retention check. */
    public static TestFile jpegWithExif() {
        String stem = "ux" + Text.rand(10);
        String marker = "UXC" + Text.rand(14);
        String exif = "UXEXIF" + Text.rand(12);
        return new TestFile(Kind.JPEG, stem, marker, exif, jpeg(marker, exif));
    }

    static byte[] text(String marker) {
        return ("UploadExposure test file " + marker + "\n"
                + "This harmless text file was uploaded by the UploadExposure Burp Suite extension to check how uploads "
                + "are stored and served. It can be deleted.\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    // ---------------------------------------------------------------- PNG

    static byte[] png(String marker) {
        byte[] base = image("png");
        // Insert a tEXt chunk right after IHDR (8-byte signature + 25-byte IHDR chunk).
        byte[] data = ("Comment\0" + marker).getBytes(StandardCharsets.ISO_8859_1);
        byte[] chunk = chunk("tEXt", data);
        int at = 33;
        byte[] out = new byte[base.length + chunk.length];
        System.arraycopy(base, 0, out, 0, at);
        System.arraycopy(chunk, 0, out, at, chunk.length);
        System.arraycopy(base, at, out, at + chunk.length, base.length - at);
        return out;
    }

    static byte[] chunk(String type, byte[] data) {
        byte[] t = type.getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[12 + data.length];
        putInt(out, 0, data.length);
        System.arraycopy(t, 0, out, 4, 4);
        System.arraycopy(data, 0, out, 8, data.length);
        CRC32 crc = new CRC32();
        crc.update(t);
        crc.update(data);
        putInt(out, 8 + data.length, (int) crc.getValue());
        return out;
    }

    private static void putInt(byte[] b, int at, int v) {
        b[at] = (byte) (v >>> 24); b[at + 1] = (byte) (v >>> 16); b[at + 2] = (byte) (v >>> 8); b[at + 3] = (byte) v;
    }

    /** True when the PNG chunk at {@code offset} has a correct CRC (used by the self-test). */
    static boolean pngChunkCrcOk(byte[] png, int offset) {
        int len = ((png[offset] & 0xff) << 24) | ((png[offset + 1] & 0xff) << 16) | ((png[offset + 2] & 0xff) << 8) | (png[offset + 3] & 0xff);
        CRC32 crc = new CRC32();
        crc.update(png, offset + 4, 4 + len);
        int at = offset + 8 + len;
        int stored = ((png[at] & 0xff) << 24) | ((png[at + 1] & 0xff) << 16) | ((png[at + 2] & 0xff) << 8) | (png[at + 3] & 0xff);
        return stored == (int) crc.getValue();
    }

    // ---------------------------------------------------------------- JPEG

    static byte[] jpeg(String marker, String exifMarker) {
        byte[] base = image("jpg");
        // After SOI (and the JFIF APP0 segment, if present) insert an optional EXIF APP1 and a COM with the marker.
        int at = 2;
        if (base.length > 6 && (base[2] & 0xff) == 0xFF && (base[3] & 0xff) == 0xE0) at = 4 + (((base[4] & 0xff) << 8) | (base[5] & 0xff));
        ByteArrayOutputStream ins = new ByteArrayOutputStream();
        if (exifMarker != null) {
            byte[] app1 = exif(exifMarker);
            ins.write(0xFF); ins.write(0xE1);
            ins.write((app1.length + 2) >>> 8); ins.write((app1.length + 2) & 0xff);
            ins.writeBytes(app1);
        }
        byte[] com = ("UploadExposure " + marker).getBytes(StandardCharsets.ISO_8859_1);
        ins.write(0xFF); ins.write(0xFE);
        ins.write((com.length + 2) >>> 8); ins.write((com.length + 2) & 0xff);
        ins.writeBytes(com);
        byte[] mid = ins.toByteArray();
        byte[] out = new byte[base.length + mid.length];
        System.arraycopy(base, 0, out, 0, at);
        System.arraycopy(mid, 0, out, at, mid.length);
        System.arraycopy(base, at, out, at + mid.length, base.length - at);
        return out;
    }

    /** A little-endian EXIF block with one IFD0 entry: Artist (0x013B, ASCII) = value. */
    static byte[] exif(String value) {
        byte[] v = (value + "\0").getBytes(StandardCharsets.ISO_8859_1);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes("Exif\0\0".getBytes(StandardCharsets.ISO_8859_1));
        o.writeBytes(new byte[]{'I', 'I', 42, 0, 8, 0, 0, 0});          // TIFF header, IFD0 at offset 8
        o.writeBytes(new byte[]{1, 0});                                 // one entry
        o.writeBytes(new byte[]{0x3B, 0x01, 2, 0});                     // tag Artist, type ASCII
        o.writeBytes(le32(v.length));                                    // count
        o.writeBytes(le32(v.length <= 4 ? 0 : 26));                      // value offset (8 + 2 + 12 + 4)
        o.writeBytes(le32(0));                                           // no next IFD
        o.writeBytes(v);
        return o.toByteArray();
    }

    private static byte[] le32(int v) {
        return new byte[]{(byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24)};
    }

    private static byte[] image(String format) {
        BufferedImage img = new BufferedImage(1, 1, BufferedImage.TYPE_INT_RGB);
        img.setRGB(0, 0, 0x3366cc);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try {
            if (!ImageIO.write(img, format, bo)) throw new IllegalStateException("no ImageIO writer for " + format);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return bo.toByteArray();
    }

    /** Whether the bytes start with the magic number of the given kind (text has none: always false). */
    public static boolean hasMagic(Kind kind, String latin1Body) {
        if (latin1Body == null) return false;
        return switch (kind) {
            case PNG -> latin1Body.startsWith("\u0089PNG\r\n\u001a\n");
            case JPEG -> latin1Body.startsWith("\u00ff\u00d8\u00ff");
            case TEXT -> false;
        };
    }
}
