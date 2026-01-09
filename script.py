import re
import json
import sys
import requests
import ast

#----------------USER INPUT HERE------------------------

# JWT = input("Please paste your JWS")

print("Paste headers (end with Ctrl+D on Linux/macOS or Ctrl+Z then Enter on Windows):")

HEADERSdictionary = sys.stdin.read()

#----------------------------------------

HEADERSdictionary = str(HEADERSdictionary)
HEADERSdictionary = HEADERSdictionary.replace('\n', ', ')
HEADERSdictionary = HEADERSdictionary[:-2]
HEADERSdictionary = '{' + HEADERSdictionary + '}'
HEADERSdictionary = str(HEADERSdictionary)
HEADERSdictionary = re.sub(r'(\w[\w-]*):\s*([^,}]+)', r'"\1": "\2"', HEADERSdictionary)
HEADERSdictionary = ast.literal_eval(HEADERSdictionary)

print("")
print("")

url = 'http://localhost:8081/index.php'
response = requests.get(url, headers=HEADERSdictionary)
print(f"Status Code: {response.status_code}")
print(f"Response recieved: {response.content}")

# validRequestLength =
# validRequestStateus

#----------------------------------------

# slicedJWT = re.split("\.", JWT)

# header = slicedJWT[0]
# payload = slicedJWT[1]
# signature = slicedJWT[2]

#----------------------------------------

# def authBypassViaUnverifiedSignature():
