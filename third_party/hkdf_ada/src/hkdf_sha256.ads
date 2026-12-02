with System.Storage_Elements;
with Interfaces;
with SHA256;

--  SPARK-proved HKDF-SHA-256 (RFC 5869).
--
--  100% proved at SPARK Level 2 -- zero pragma Assume, zero unproved
--  checks.  This is a concrete, manually written package (not a
--  generic instantiation) so that gnatprove can verify all contracts.
--
--  The companion generic HKDF package (hkdf.ads) is an unproved
--  convenience layer with SPARK_Mode (Off); use this package when
--  formal verification is required.

package HKDF_SHA256 is

   pragma Pure;
   pragma SPARK_Mode;

   use type System.Storage_Elements.Storage_Offset;
   use type Interfaces.Unsigned_64;

   --  Library-level alias so users don't need to "with System.Storage_Elements"
   --  directly. Byte_Array is semantically identical to
   --  System.Storage_Elements.Storage_Array.
   subtype Byte_Array is System.Storage_Elements.Storage_Array;

   Hash_Len : constant System.Storage_Elements.Storage_Offset :=
     SHA256.Digest_Length;  --  32

   Max_OKM_Length : constant System.Storage_Elements.Storage_Offset :=
     255 * Hash_Len;  --  8160

   --  Max info length bounded so that T_prev || info || counter fits
   --  within Storage_Offset range and HMAC message-length limits.
   Max_Info_Length : constant System.Storage_Elements.Storage_Offset :=
     SHA256.Max_Data_Length - Hash_Len - 1;

   Max_Data_Length : constant System.Storage_Elements.Storage_Offset :=
     SHA256.Max_Data_Length;

   subtype PRK_Type is Byte_Array (1 .. Hash_Len);

   procedure Extract (Salt : Byte_Array;
                      IKM  : Byte_Array;
                      PRK  : out PRK_Type)
     with Pre => Salt'First >= 0
               and then Salt'Last <= Max_Data_Length
               and then IKM'First >= 0
               and then IKM'Last <= Max_Data_Length
               and then Interfaces.Unsigned_64 (Salt'Length) <=
                 SHA256.Max_Message_Bytes
               and then Interfaces.Unsigned_64 (IKM'Length) <=
                 SHA256.Max_Message_Bytes
               and then Interfaces.Unsigned_64 (IKM'Length) <=
                 SHA256.Max_Message_Bytes
                   - Interfaces.Unsigned_64 (SHA256.Block_Length),
          Depends => (PRK => (Salt, IKM));
   --  PRK = HMAC-SHA-256(salt, IKM)
   --  If Salt'Length = 0, a string of Hash_Len zeros is used internally.

   procedure Expand (PRK  : PRK_Type;
                     Info : Byte_Array;
                     OKM  : out Byte_Array)
     with Pre => Info'First >= 0
               and then Info'Last < Max_Data_Length
               and then Info'Length <= Max_Info_Length
               and then OKM'First >= 0
               and then OKM'Last <= Max_Data_Length
               and then OKM'Length >= 1
               and then OKM'Length <= Max_OKM_Length
               and then Interfaces.Unsigned_64 (Info'Length) + 1 <=
                 SHA256.Max_Message_Bytes
                   - Interfaces.Unsigned_64 (SHA256.Block_Length)
               and then Interfaces.Unsigned_64 (Hash_Len)
                   + Interfaces.Unsigned_64 (Info'Length) + 1 <=
                 SHA256.Max_Message_Bytes
                   - Interfaces.Unsigned_64 (SHA256.Block_Length),
          Depends => (OKM => (PRK, Info, OKM));
   --  OKM = HKDF-Expand(PRK, info, L) where L = OKM'Length

end HKDF_SHA256;
