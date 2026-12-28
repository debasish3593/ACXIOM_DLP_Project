table 50100 "SDLP Incident"
{
    Caption = 'SmartDLP Incident';
    DataClassification = CustomerContent;

    fields
    {
        field(1; "Entry No."; Integer) { AutoIncrement = true; }
        field(2; "Incident Type"; Enum "SDLP Incident Type") { }
        field(3; "User ID"; Code[50]) { }
        field(4; "Description"; Text[250]) { }
        field(5; "Severity"; Enum "SDLP Severity") { }
        field(6; "Created At"; DateTime) { }
        field(7; "Resolved"; Boolean) { }
    }

    keys
    {
        key(PK; "Entry No.") { Clustered = true; }
    }
}
