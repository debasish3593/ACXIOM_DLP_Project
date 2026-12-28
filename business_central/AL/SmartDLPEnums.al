enum 50101 "SDLP Incident Type"
{
    Extensible = true;
    value(0; "Data Export") { Caption = 'Data Export'; }
    value(1; "Endpoint Alert") { Caption = 'Endpoint Alert'; }
    value(2; "Access Violation") { Caption = 'Access Violation'; }
}

enum 50102 "SDLP Severity"
{
    Extensible = true;
    value(0; Low) { Caption = 'Low'; }
    value(1; Medium) { Caption = 'Medium'; }
    value(2; High) { Caption = 'High'; }
    value(3; Critical) { Caption = 'Critical'; }
}
