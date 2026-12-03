pragma SPARK_Mode (On);

with Sparquic.Types;      use Sparquic.Types;
with Sparquic.Header;     use Sparquic.Header;
with Sparquic.App_Config; use Sparquic.App_Config;

--  Open-addressed O(1) hash bucket helpers for QUIC Connection ID tables.
--  Isolated into its own SPARK unit so 65K-bucket linear probing & tombstone
--  compaction prove independently without inflating Connection_Table VCs.
package Sparquic.CID_Hash with
  SPARK_Mode => On
is
   CID_Hash_Buckets : constant := 65536;
   CID_Hash_Mask    : constant U32 := U32 (CID_Hash_Buckets - 1);
   subtype CID_Bucket_Index is Natural range 0 .. CID_Hash_Buckets - 1;
   subtype CID_Bucket_Pos   is Natural range 0 .. CID_Hash_Buckets;

   Max_Extra_CIDs : constant := 3;
   subtype Extra_CID_Index is Positive range 1 .. Max_Extra_CIDs;
   subtype Alt_Reg_Index   is Positive range 1 .. Max_Extra_CIDs + 1;

   subtype Conn_Idx_Range is Positive range 1 .. App_Max_Connections;
   subtype Conn_Pos_Val   is Natural  range 0 .. App_Max_Connections;

   type Slot_Hash_Array   is array (Conn_Idx_Range) of U32;
   type Slot_Bucket_Array is array (Conn_Idx_Range) of CID_Bucket_Pos;
   type CID_Bucket_Array  is array (CID_Bucket_Index) of Conn_Pos_Val;
   type CID_Tomb_Array    is array (CID_Bucket_Index) of Boolean;
   type Alt_Hash_Matrix   is array (Conn_Idx_Range, Alt_Reg_Index) of U32;
   type Alt_Bucket_Matrix is array (Conn_Idx_Range, Alt_Reg_Index) of CID_Bucket_Pos;

   --  FNV-1a 32-bit hash over DCID.Data (1 .. DCID.Length).  This is a load-spreading
   --  function only; no collision-resistance or DoS-resistance property is claimed.
   function CID_Hash32 (DCID : Connection_ID) return U32 with
     Global => null;

   --  Successor bucket in the circular open-addressed table.
   function Next_Bucket (B : CID_Bucket_Index) return CID_Bucket_Index is
     (if B = CID_Hash_Buckets - 1 then 0 else B + 1);

   --  Linear-probe insertion of connection slot Idx starting at Start_B.
   procedure Insert_Bucket_Slot
     (Buckets     : in out CID_Bucket_Array;
      Slot_Bucket : in out Slot_Bucket_Array;
      Idx         : Conn_Idx_Range;
      Start_B     : CID_Bucket_Index)
   with
     Global => null,
     Post   =>
       --  Unrelated connection slots keep their bucket positions.
       (for all J in Conn_Idx_Range =>
          (if J /= Idx then Slot_Bucket (J) = Slot_Bucket'Old (J)))
       --  Occupied buckets are never overwritten; at most one empty bucket becomes Idx.
       and then (for all B in CID_Bucket_Index =>
                   Buckets (B) = Buckets'Old (B)
                   or else (Buckets'Old (B) = 0
                            and then Buckets (B) = Idx
                            and then Slot_Bucket (Idx) = B + 1))
       --  Soundness: a changed position always points at a bucket holding Idx.
       and then (if Slot_Bucket (Idx) /= Slot_Bucket'Old (Idx) then
                   Slot_Bucket (Idx) >= 1
                   and then Buckets (Slot_Bucket (Idx) - 1) = Idx)
       --  Completeness: insertion succeeds whenever any empty bucket exists.
       and then (if (for some B in CID_Bucket_Index => Buckets'Old (B) = 0) then
                   Slot_Bucket (Idx) >= 1
                   and then Buckets (Slot_Bucket (Idx) - 1) = Idx
                   and then Buckets'Old (Slot_Bucket (Idx) - 1) = 0);

   --  Remove Idx from bucket B_Pos - 1 (if it is still there) leaving a tombstone.
   procedure Remove_Bucket_Slot
     (Buckets : in out CID_Bucket_Array;
      Tombs   : in out CID_Tomb_Array;
      B_Pos   : CID_Bucket_Pos;
      Idx     : Conn_Idx_Range)
   with
     Global => null,
     Post   =>
       (for all B in CID_Bucket_Index =>
          (if B_Pos = 0 or else B /= B_Pos - 1 or else Buckets'Old (B) /= Idx then
             Buckets (B) = Buckets'Old (B)))
       and then (if B_Pos > 0 and then Buckets'Old (B_Pos - 1) = Idx then
                   Buckets (B_Pos - 1) = 0);

   procedure Insert_Alt_Slot
     (Alt_Hash    : in out Alt_Hash_Matrix;
      Alt_Bucket  : in out Alt_Bucket_Matrix;
      Alt_Buckets : in out CID_Bucket_Array;
      Idx         : Conn_Idx_Range;
      Alt_CID     : Connection_ID)
   with
     Global => null,
     Post   =>
       (for all J in Conn_Idx_Range =>
          (for all K in Alt_Reg_Index =>
             (if J /= Idx then
                Alt_Hash (J, K) = Alt_Hash'Old (J, K)
                and then Alt_Bucket (J, K) = Alt_Bucket'Old (J, K))))
       and then (for all B in CID_Bucket_Index =>
                   Alt_Buckets (B) = Alt_Buckets'Old (B)
                   or else (Alt_Buckets'Old (B) = 0 and then Alt_Buckets (B) = Idx));

   procedure Clear_Conn_Alt_Buckets
     (Alt_Hash    : in out Alt_Hash_Matrix;
      Alt_Bucket  : in out Alt_Bucket_Matrix;
      Alt_Buckets : in out CID_Bucket_Array;
      Alt_Tombs   : in out CID_Tomb_Array;
      Idx         : Conn_Idx_Range)
   with
     Global => null,
     Post   =>
       (for all K in Alt_Reg_Index =>
          Alt_Hash (Idx, K) = 0 and then Alt_Bucket (Idx, K) = 0)
       and then (for all J in Conn_Idx_Range =>
                   (for all K in Alt_Reg_Index =>
                      (if J /= Idx then
                         Alt_Hash (J, K) = Alt_Hash'Old (J, K)
                         and then Alt_Bucket (J, K) = Alt_Bucket'Old (J, K))))
       --  Only buckets that referenced Idx may be cleared; other owners are untouched.
       and then (for all B in CID_Bucket_Index =>
                   Alt_Buckets (B) = Alt_Buckets'Old (B)
                   or else (Alt_Buckets'Old (B) = Idx and then Alt_Buckets (B) = 0));

end Sparquic.CID_Hash;
