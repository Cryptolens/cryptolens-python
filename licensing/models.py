# -*- coding: utf-8 -*-
"""
Created on Wed Jan 23 09:47:26 2019

@author: Artem Los
"""
import xml.etree.ElementTree
import json
import base64
import datetime
import copy
import time

from licensing.internal import HelperMethods, _accept_rsa_pub_key

class ActivatedMachine:
    def __init__(self, IP, Mid, Time, FriendlyName="", FloatingExpires = ""):
        self.IP = IP
        self.Mid = Mid
        
        # TODO: check if time is int, and convert to datetime in this case.
        self.Time = Time
        self.FriendlyName = FriendlyName
        self.FloatingExpires = FloatingExpires
        
class Reseller:
    
    """
    Information about the reseller.
    """
    
    def __init__(self, Id, InviteId, ResellerUserId, Created, Name, Url, Email, Phone, Description):
        self.Id = Id
        self.InviteId = InviteId
        self.ResellerUserId = ResellerUserId
        self.Created = Created
        self.Name = Name
        self.Url = Url
        self.Email = Email
        self.Phone = Phone
        self.Description = Description
                

class LicenseKey:
    
    def __init__(self, ProductId, ID, Key, Created, Expires, Period, F1, F2,\
                 F3, F4, F5, F6, F7, F8, Notes, Block, GlobalId, Customer, \
                 ActivatedMachines, TrialActivation, MaxNoOfMachines, \
                 AllowedMachines, DataObjects, SignDate, Reseller, RawResponse):
        
        self.product_id = ProductId
        self.id = ID
        self.key = Key
        self.created = Created
        self.expires = Expires
        self.period = Period
        self.f1 = F1
        self.f2 = F2
        self.f3 = F3
        self.f4 = F4
        self.f5 = F5
        self.f6 = F6
        self.f7 = F7
        self.f8 = F8
        self.notes = Notes
        self.block = Block
        self.global_id = GlobalId
        self.customer = Customer
        self.activated_machines = ActivatedMachines
        self.trial_activation = TrialActivation
        self.max_no_of_machines = MaxNoOfMachines
        self.allowed_machines = AllowedMachines
        self.data_objects = DataObjects
        self.sign_date = SignDate
        self.reseller = Reseller
        self.raw_response = RawResponse
        
    @staticmethod
    def from_response(response):
        
        if response.result == 1:
            raise ValueError("The response did not contain any license key object since it was unsuccessful. Message '{0}'.".format(response.message))
        
        obj = json.loads(base64.b64decode(response.license_key).decode('utf-8'))
        return LicenseKey._from_claims(obj, response)

    @staticmethod
    def _from_claims(obj, response, mldsa=False):
        if mldsa:
            obj = dict(obj)
            # Field restrictions can omit claims. Never invent values for them.
            for field in ("ID", "Created", "Expires", "Period", "F1", "F2", "F3", "F4", "F5", "F6",
                          "F7", "F8", "Notes", "Block", "GlobalId", "Customer", "ActivatedMachines",
                          "TrialActivation", "MaxNoOfMachines", "AllowedMachines", "DataObjects", "SignDate"):
                obj.setdefault(field, None)

        def as_date(value):
            if mldsa and value is None:
                return None
            return datetime.datetime.fromtimestamp(value)

        reseller = None
        
        if "Reseller" in obj and obj["Reseller"] != None:
            reseller = Reseller(**obj["Reseller"])

        try:
            as_date(obj["Expires"])
        except: 
            raise ValueError("The expiration date cannot be converted to a datetime object. Please try setting the period to a lower value. Read more: https://github.com/Cryptolens/cryptolens-python/tree/master#the-expiration-date-cannot-be-converted-to-a-datetime-object-please-try-setting-the-period-to-a-lower-value")

        return LicenseKey(obj["ProductId"], obj["ID"], obj["Key"], as_date(obj["Created"]),\
                          as_date(obj["Expires"]), obj["Period"], obj["F1"], obj["F2"], \
                          obj["F3"], obj["F4"],obj["F5"],obj["F6"], obj["F7"], \
                          obj["F8"], obj["Notes"], obj["Block"], obj["GlobalId"],\
                          obj["Customer"], LicenseKey.__load_activated_machines(obj["ActivatedMachines"], mldsa), obj["TrialActivation"], \
                          obj["MaxNoOfMachines"], obj["AllowedMachines"], obj["DataObjects"], \
                          as_date(obj["SignDate"]),reseller, response)
        
    def save_as_string(self):
        """
        Save the license as a string that can later be read by load_from_string.
        """
        if isinstance(self.raw_response, (str, bytes)):
            return self.raw_response.decode("utf-8") if isinstance(self.raw_response, bytes) else self.raw_response
        res = copy.copy(self.raw_response.__dict__)
        res["licenseKey"] = res["license_key"]
        res.pop("license_key", None)
        return json.dumps(res)
    
    @staticmethod
    @_accept_rsa_pub_key
    def load_from_string(public_key, string, signature_expiration_interval = -1):
        """
        Loads a license from a string generated by save_as_string.
        public_key accepts RSA XML or an ML-DSA public key (PEM or Base64).
        The legacy keyword rsa_pub_key remains supported as an alias for public_key.
        Note: if an error occurs, None will be returned. An error can occur
        if the license string has been tampered with or if the public key is
        incorrectly formatted.
        
        :param signature_expiration_interval: If the license key was signed,
        this method will check so that no more than "signatureExpirationInterval" 
        days have passed since the last activation.
        """
        
        pubKey = RSAPublicKey._try_from_string(public_key)
        if pubKey is None:
            try:
                from licensing import mldsa

                signed = mldsa._verified_claims(string, public_key)
                if signature_expiration_interval > 0:
                    timestamp = signed["license"].get("SignDate")
                    if type(timestamp) is not int:
                        return None
                    signed_at = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
                    if signed_at + datetime.timedelta(days=signature_expiration_interval) < datetime.datetime.now(datetime.timezone.utc):
                        return None
                return LicenseKey._from_claims(signed["license"], string, mldsa=True)
            except (ImportError, ValueError, KeyError, TypeError, OverflowError, OSError):
                return None

        response = Response("","","","")
        
        try:
            response = Response.from_string(string)
        except Exception as ex:
            return None
        
        if response.result == "1":
            return None
        else:
            try:
                if HelperMethods.verify_signature(response, pubKey):
                    
                    licenseKey = LicenseKey.from_response(response)
                    
                    sign_date = licenseKey.sign_date
                    if sign_date.tzinfo is None:           
                        # A naive sign_date is in local time.
                        sign_date = datetime.datetime.fromtimestamp(sign_date.timestamp(), datetime.timezone.utc)
                                        
                    if signature_expiration_interval > 0 and \
                    (sign_date + datetime.timedelta(days=1*signature_expiration_interval) < datetime.datetime.now(datetime.timezone.utc)):
                        return None
                    
                    return licenseKey
                else:
                    return None
            except Exception:
                return None
      
    @staticmethod
    def __load_activated_machines(obj, mldsa=False):
        
        if obj == None:
            return None
        
        arr = []
        
        for item in obj:
            # Restricted floating activations can include a null node-locked entry.
            if item is None:
                continue

            if mldsa:
                arr.append(ActivatedMachine(item.get("IP"), item["Mid"], item.get("Time"),
                                            item.get("FriendlyName", ""), item.get("FloatingExpires", "")))
            else:
                arr.append(ActivatedMachine(**item))
        
        return arr

class Response:
    
    def __init__(self, license_key, signature, result, message, metadata=None):
        self.license_key = license_key
        self.signature = signature
        self.result = result
        self.message = message
        self.metadata = metadata
        
    @staticmethod
    def from_string(responseString):        
        obj = dict((k.lower(),v) for k,v in json.loads(responseString).items())
        
        licenseKey = ""
        signature = ""
        result = 0
        message = ""
        metadata = None
        
        if "licensekey" in obj:
            licenseKey = obj["licensekey"]
            
        if "signature" in obj:
            signature = obj["signature"]
        
        if "message" in obj:
            message = obj["message"]
            
        if "result" in obj:
            result = obj["result"]
        else:
            result = 1
            
        if "metadata" in obj:
            metadata = obj["metadata"]
            

        
        return Response(licenseKey, signature, result, message, metadata)
        
class RSAPublicKey:
    
    def __init__(self, modulus, exponent):
        self.modulus = modulus
        self.exponent = exponent
        
    @staticmethod
    def from_string(rsaPubKeyString):
        """
        The rsaPubKeyString can be found at https://app.cryptolens.io/User/Security.
        It should be of the following format:
            <RSAKeyValue><Modulus>...</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>
        """
        rsaKey = xml.etree.ElementTree.fromstring(rsaPubKeyString)
        return RSAPublicKey(rsaKey.find('Modulus').text, rsaKey.find('Exponent').text)

    @staticmethod
    def _try_from_string(public_key):
        # Let the XML parser handle BOMs and encodings before considering ML-DSA.
        try:
            return RSAPublicKey.from_string(public_key)
        except (xml.etree.ElementTree.ParseError, AttributeError, LookupError, TypeError, ValueError):
            return None
