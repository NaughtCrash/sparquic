with Ada.Command_Line;
with Interfaces.C;
with Interfaces.C.Strings;
pragma Warnings (Off, "no entities of ""Fuzz_Dispatch"" are referenced");
with Fuzz_Dispatch;
pragma Warnings (On, "no entities of ""Fuzz_Dispatch"" are referenced");

procedure Parser_Fuzz_Main is
   use Interfaces.C;
   use Interfaces.C.Strings;

   function C_Fuzz_Run
     (Seconds   : int;
      Crash_Dir : chars_ptr) return int
   with
     Import        => True,
     Convention    => C,
     External_Name => "sparquic_parser_fuzz_run";

   Secs : int := 20;
   Dir  : chars_ptr := Null_Ptr;
   Rc   : int;
   Dummy : constant Boolean := Fuzz_Dispatch'Elaborated;
begin
   pragma Unreferenced (Dummy);
   if Ada.Command_Line.Argument_Count >= 1 then
      Secs := int'Value (Ada.Command_Line.Argument (1));
   end if;
   if Ada.Command_Line.Argument_Count >= 2 then
      Dir := New_String (Ada.Command_Line.Argument (2));
   end if;
   Rc := C_Fuzz_Run (Secs, Dir);
   if Dir /= Null_Ptr then
      Free (Dir);
   end if;
   if Rc /= 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Parser_Fuzz_Main;
