# SharpWebClientScanner

A small CSharp tool to scan whether webclient is active or not.

<img width="948" height="166" alt="image" src="https://github.com/user-attachments/assets/d0edd589-54f7-4301-973a-ac5bace7618c" />

## Usage

Quick usage, on a computer that is integrated in the domain your target.
```
# Using current session : 
> SharpWebClientScanner.exe -r 192.168.56.1/24

# Using credentials
> SharpWebClientScanner.exe -r 192.168.56.1/24 -d domain.local -u user -p user
```

All options :
```
  -r, --ranges      Required. One or several IP address range CIDR (Format : --targets 192.168.56.1/24 192.168.1.1/32 [...]
  -d, --domain      The domain name to connect with. If not provided, use current session.
  -u, --user        The username to connect with. If not provided, use current session.
  -p, --password    The password of the user to connect with. If not provided, use current session.
  -t, --threads     (Default: 50) Number of parallel threads (default: 50)
  -v, --verbose     (Default: false) Enable verbose mode
  --help            Display this help screen.
  --version         Display version information.   
```


## Compile

```
dotnet publish -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true /p:EnableCompressionInSingleFile=true
```

Then go to bin\Release\net8.0\win-x64\publish\, and the binary should be there.


