with System.Storage_Elements;

--  Generic HKDF (RFC 5869) for any HMAC function.
--
--  WARNING: This generic package is NOT analyzed by SPARK/gnatprove.
--  Generic formal subprograms have no contracts, so gnatprove skips
--  instantiated units.  For a SPARK-proved HKDF-SHA-256, use the
--  concrete HKDF_SHA256 package instead.

generic
   Hash_Length : System.Storage_Elements.Storage_Offset;

   with procedure HMAC_Compute
     (Key     : System.Storage_Elements.Storage_Array;
      Message : System.Storage_Elements.Storage_Array;
      Digest  : out System.Storage_Elements.Storage_Array);

package HKDF is

   pragma Pure;
   pragma SPARK_Mode (Off);

   use type System.Storage_Elements.Storage_Offset;

   --  Library-level alias so users don't need to "with System.Storage_Elements"
   --  directly. Byte_Array is semantically identical to
   --  System.Storage_Elements.Storage_Array.
   subtype Byte_Array is System.Storage_Elements.Storage_Array;

   subtype PRK_Type is Byte_Array (1 .. Hash_Length);

   procedure Extract (Salt : Byte_Array;
                      IKM  : Byte_Array;
                      PRK  : out PRK_Type)
     with Pre => Salt'Length <=
                   System.Storage_Elements.Storage_Offset'Last / 2
                and then IKM'Length <=
                   System.Storage_Elements.Storage_Offset'Last / 2;
   --  PRK = HMAC-Hash(salt, IKM)
   --  If Salt is empty, a string of Hash_Length zeros is used.

   procedure Expand (PRK  : PRK_Type;
                     Info : Byte_Array;
                     OKM  : out Byte_Array)
     with Pre => OKM'Length >= 1
                and then OKM'Length <= 255 * Hash_Length
                and then Info'Length <=
                   System.Storage_Elements.Storage_Offset'Last / 2
                     - Hash_Length - 1;
   --  OKM = HKDF-Expand(PRK, info, L)  where L = OKM'Length

end HKDF;
