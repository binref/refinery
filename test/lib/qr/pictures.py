from __future__ import annotations

import base64
import io
import math
import random

from typing import TYPE_CHECKING

import PIL.Image

from PIL import ImageChops, ImageDraw, ImageFilter, ImageFont, ImageOps
from PIL.Image import Resampling, Transform

if TYPE_CHECKING:
    from PIL.Image import Image

BLACK, WHITE = 0, 255

SMALL = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG8AAJ8sfAARQUQAgCYAAIA0AACOADgAAFUAAD/F/gALMRI'
    'Am4QKADAB9AAR60gAwH+dQD/IvACAlEYBHwxBQLI+agBRd5NAgBi4AB9B/gBAVwLyP0YW50ZISUAAAAASUVORK5CYII='
)

MEDIUM = (
    'iVBORw0KGgoAAAANSUhEUgAAACUAAAAlAQAAAADt5R2uAAAA6UlEQVR42gHeACH/AAEQHMQAAH0bSRXwAEVNAV0QAgDdTjgAAgDSCzgAAH1nAfXw'
    'AQFUAP+sAP+0Au/4ATG3wNYCA8cx/De3AOngmA8oA78i4ifEAnmnDQjAAgsGjs84ANgeVAz4BAJ3BfEQAsIUlyPIAKMWHscIA9Clw+xAA1r2JWmd'
    'AD3ys2jAAJ/4EoYoACie1iPYAJs0MtzIAXgw+NEPAQIUZA3BAPhg0EYYBM7r2xlCAlIH9eHQAP8YmtcYBAK9GL4gA32XFMABBMg1GJkoAgAta92I'
    'AgAKmhv4AH1LAUzIAQFyPbvVeYNRlcZefUEAAAAASUVORK5CYII='
)

LARGE = (
    'iVBORw0KGgoAAAANSUhEUgAAAD0AAAA9AQAAAAA2GVxEAAACMElEQVR42gElAtr9AAHi+ttqDuQAAnx9tfsj4sHwAsiR/9oLYSAgAgBSZfPJXZAA'
    'AgBC1Z0a2DgAA1ujHxWDHOa6AQFUAAAAAP+sAP/L/NdsM7/4AAR+L6ADrCKoAM8F2Rl7FjxIBM40L/4SUy1qAv3nlhPRDlVwBOcauaUDzRfWACoN'
    '+EJqCrj4Aw9Z9kz3pQsVA1iX2MG2zQ8lA++cJNA6VXY0AyHOBgEgc+WMAeGp2iL/2+7yAkkHuEIns004AvOx+/OXeWwQAZPqbDBi2+LAATUCEd5n'
    '3GnOAqoBTjLR/hnAAAUCX7ZBjgPYA/3zF68dmq+wAURjDQ7bQ79hA9zccMiw2C0dAOAOF7BjrCAQADd77Fd+B/dIATU+8bHwW/XrAGcPGdcsEod4'
    'BBlIPskXYIT4BOa3lDNdSyToA+pe+cS790SsAnkjThnyvwYAAFzAF6jhrisYAXrrQ6/L8KVBA9yO6gTMyQ24ALvsYR6bVbLoAdhCFXm7SbXnAB6X'
    '3FZuD+7IARg3H5UKY+j4AMo/GcuoEJfgANToF7jBjgAQBAdf0TbdFiPnAsExQokRkSfIAjb7zBnyv/uAAKjkk6jhrisYAGcfLlcjEje4Alrr1i76'
    'T5EIA7ctQafA1/w7AA2+F6BDjEAIAP9z7EduD6c4AAEPVlUNcAUwAH2JCbc4EIdgAwe7ShXlXoYIAgDfIbgSOZHQAEUsNKYEYN7wA1sRmP4Zt0+Q'
    'AQEY/qQoxY9JIEvnyUGQBUQAAAAASUVORK5CYII='
)

OTHER = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG8AAJ8sfAARQUQAgCYAAIA0AAAfQ3wAAFUAAD/F/gALMRI'
    'AmtwKAHw9+kE+yYTAxeaNQD/IvACAlEYAX0R6gLIGagBRf4tAgCi4AB9Z/gBATwrHUAaa8HjVPkAAAAASUVORK5CYII='
)

INNER = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG8AAJ8EfAARRUQAgCIAAIAUAACOBDgAAFUAAL+4/gCERrg'
    'Abbe3AE8B/0D+ZLpAzIoMQH/Z/oCAvvgAH0OeAMHOkMCAC6IAUUACwI43hgAAW8g9IQYNAkMqT4AAAAASUVORK5CYII='
)

RARE_KANJI = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG0AAJ8ufAARb0QAgCwAAIAWAAAfRXwAAFUAAD/x/gABDKoAbIkwgFR'
    '2u0D4mTlBLcK0gD/IaACAhPwAH3hsAMH40UCAOAAAUUGDQI48wABASolewUapecmM9sAAAAASUVORK5CYII='
)

DIGITS = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAGEAAB9JfACyDAgAgD4AAIAiAACOLjgAAFUAAL+6/gD/qsIAMKjEAHR'
    '48wD32ToADDAIAD/F5gBAYnmAH386ALI7pADIwoMBAAiXQNbAEgAATb4uvwdBE1qZF0AAAAASUVORK5CYII='
)

FOUR_DIGITS = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAHUAAB9VfACyPggAgCoAAIAEAACOBjgAAFUAAL+K/gALMRIAOcqqADc'
    'rDgDLc0MAKUI0AH/Gj8CAkzgAH392AMHMOwCAEcgAUVDCAI43hgAAXrYL3YZlUQqQZkAAAAASUVORK5CYII='
)

DIGITS_V10 = (
    'iVBORw0KGgoAAAANSUhEUgAAADkAAAA5AQAAAACkY74oAAACDElEQVR42gEBAv79AAFU6PKATMAABHzy4eyf+x8AAwfrlQH7kASYAgBeAULbOgAAAgA2V5Ut'
    'vAAABDhQhigeBw4AAQFUAAAAAOvAAP9C8FyezP+AAcWxJiSbvfT0AWOBDE4Q/yATAwMCGbzx1iWMADvtVO8zqwUAAHGCvCii/UAAAy5Eu02REiYzANwviMT+'
    '2eeAAj5Vj1ygAxMAAibuoVsdJDMAA9fuyDQb7jsCAZwz6QoZJyfXAfuxy/lB+nFkArY/csvzVCwAAxbu6xEVVmTyABQshUr+3+kAAgru/FcI3QQAA/Ha/tD0'
    '6YtoA3MQPDXP1jIOABBbOwDbQgQAAmfHJlwtSXEAAwoyiLH/4/jXAfcdjPzMAwwJBBlWAaX+/8j6AA4ow+UPvbcAACUH7Dc64RgAA1C9k6HcCeRbA+DmsbNV'
    'DxnxAjJFIiiWCcsAAgljrewVPCMAA9Dn1xYACO0WAp9t1CfnzCuAAA5gAvbJu3UAAIRG9GxU59gAAPIJwS2RsyqAAxhJShXDP+cRA7oQX/o3L+77AKzvdTDD'
    'AA2AAhoZT327UtAAAFmz/GITBIAAAQfdfT7wHLqbAP0FMwAy/wAAAf8Ndhqbc8gOAgKnUrjjNeUAAX0/pTzv0RWOAUUH5w0CP4R7AyMtJ5fg104DAgC3+viW'
    'LUQABDhrANsGSS/BAQGYDbNT8g/TSJfGxMDEprQAAAAASUVORK5CYII='
)

DIGITS_V30 = (
    'iVBORw0KGgoAAAANSUhEUgAAAIkAAACJAQAAAAAwXyZkAAAJ90lEQVR42lXQ+V/S9wPA8ffn8wFNUNSWkubtbN63ZeaBiVZSWZ6UlaZ5dJiVa1ZD4+vxLY+y'
    'tiWUq9ah5bIyNRUrxPBoah6lQIiUIpZkh6IcIbgf9t2+3+/rL3g+XhDU9JDaY7dSmaeQYO6l6MvYLJgSdeBY+Vxa1ID/t0Knjk1tlgDRVg6tSip0TQmmGeqv'
    'DeZ0YHkw+BTlk+Zm4OWnOquoifm8GQAoFGv908PQMxpVp+Vpxy+LSMQDlO9kPGLcIPgAp+0Uu9CfbDn3AIKiwf/1gQUtNpleD0bSaZr57Ybk1MKK8xDgpQdp'
    'hcsgxXHWEZN2U/RXKypKJidzQe2ifu4LT0e7zYZnwwBImXa0bqgTNQxvP/W03caZPQ2g+hXjbNbXaTx84rU+v/jYgc8tEEiXJ+h6WwtHeOtvfGdTobPbDFnU'
    'BYcEs1ov14j68sseHG1U6CE/eV8BAZsTVN8VwIc1RiM423AkvpWusP5RZGGBk5xQ39TP4JuD3vQgZvgnOwWZM2MuNEU3TwAYlpPJoHkE6+xTR8GmZLnBVJCy'
    '4Gg91yJqnHtz6nG7o/ONaQDVO71ks2bnzM058XqCvJyS/hYA0hOYEpmlkuEtv8T6mlM1AZBFXXCo1FhryP4hLr/s55NVf7tS4lW+z8FhjdGbv10X4kasLEoc'
    'T6gfYDP45oCVHqSFkQUryKwj5gJTdDMKoLTlcasbWCt08tebUfQeVbsexSDP/K6jj6HDSXEbsG5Sao/J83JInhbZcdXxrYn50OhZXuqVklMYBK18eeltcjPz'
    'm9oUo6Aov+kfmJC0d6AJTSpIJR75sMiXGSqqxoHhr14fo/nMpvlwyiivmFhjBlCvo698uRZOWKP5hNpBIHcTTkpA6b5WDEa2XkF+diRAYIpu9geokEiG/wTL'
    'RCc/xKL8m/ks1yQiwlDbHHNAe8bGbV2SMACaVlDqUMLEJ54Jjt1u5iOxjU1dYdFzElA6FbdUIiMpGYHZr9ktP1b5A0jam+imJk10FuxRLfJltKNV48Dwiq04'
    'mt+Knw+nPOUVP6sxA0AS1DsqDTDjSO2p+Ow+zrSMiuBRlkGlQ8zu+svta5LC9BdD61AhkfXRvSxTgsjJsVsmnXEdz0MYaq8kB7TnZNrW6fAB6LHJpjpIk/i2'
    'LMyhRz9gJBHhdgUUs7pB6RRpqURGYjAC9ynZfieq/AGQtiJbSLSvhHY7V0tF5jnFGypsIXSl6YR0rPaw87QYW7GpYTcAkqDuUam/mbHU/hotu69vmgZA6b5q'
    'DEYexiPzE9WCiv7mACpStI5pIvtuvMM+dmEi9I+kPL0ZhKH2ybmC9q6kEWew2OTVenuZkDxN4nLVwYpvPvQ+j5daePMUBsEopLPNyXe/9+oIy1l2XoLtLIfk'
    'GyaihjehbxVkKb7wOV3JuTqwiRBXphMiXu1h4nlVtNa5/hwAn1t7Lkr9CcZS26v4LBznYxoARVN/1GHkZB55MFHNj+9q1qPC645xn1ixBEXO7hEUI+lGNxMA'
    '2UevQha1PlxgciyXdoT77U5aQIS32ywOcAZUTJr2ZrS3ilKdAdNKYC1uC5yfupT/Pqrn44MwKlC12mSTaM2Edrt+S2VmuXI9FWWO/sZlNFS02sNu6VWxyrne'
    'AgBRa89FqS/RWGqr+R9XffEMeYA8aKXmJ/ztemzVLqx2PtxPMfy40c0EQA5Rq2Cw5F1FY+Oboz0bVu1OWoBmpw9Ey6oxCqPZfck7NB9uuu0AZ6ZINySzBAYD'
    'v0H5LDC46iBAGreMGlXMxxRu4BWtLXkRPDK8C2UJ8C67UKJVD8WzV0WIc/kaAMYZPUZZvmF4aYgGn6XLzUgDqNsT8eb41u0t4i2wenTyc88wFQ7+zAv47Qnn'
    'jnNt2UHDeVKTCYDsOQ0wmMBWNDYu+omIfrt3A0ia8mVYpuM3tWx2449JKPFdu52os/hZ8ftJ92YozpYn2mF7W0iF3kVOxQwdFN8q+FnB+tT7QvRVD7aYxI0W'
    'jSlXPRTOlgvyndnjABlmlk/2/9zZd6/eL1d9yECKPQ1q9z2Hi7mEQR4ViAUmnb4IFeIinUGkoqxI3ScR/IKxkE80CUAv1Os20IsCv29xEHUWE+/6A9Q4ZXBb'
    'go49lJAnXplqZUCUEkHpXdJ+ycBhBmNZ+linJrjVDADua5sIUtN9AiusX19dXb5vhgr5dHuKWO0zH1UvkL1r+owPuNoB7onuF1nLd+LlMbn62dPcDCVAPCwN'
    'aO65XeVzC8eF7g2431jREBfpDAq5UOKHa4ng74VChLclSPcxccjFKQsmLqnw8v238qW/3oC41weX3TckiOi5DJUWtaPiwTjc4QXrcb1RJ9+37uBlZ34cyKXC'
    'a1254iPvdp+GPNNc8Hdjfh/+rwvqQpIvH/rHdYi+Ey+PycXR/nFlEwO6yj8tHh/dswx3ixmNFJn2uxZ7P5qZqcms/R27/tn8PPBZqD94l14UqPXXr3v+AHWD'
    'Mui9axkBGj0qXpma2E0YIyIe1oOdvQOY/dicuGqLoecrE5gQF97ogk7WztvuohNU5vziFZUGuUfUvRpkT81fNzFMpg80HuDkIK19P+CeGw/cH/D/mrM3z+DD'
    'mjMoZu3W0c3N6paRENWEz0BGvxEVOcs30Fw8/npcebJGxrBdz36NBu6UetQ9elugdq2DWIAh3kMB5NmLBm2h05151pltsQueqowwa8TJdiDb7mF/EUYrer/H'
    'JYVdVy5y+vLLmMq9kYV63vPe9gvBLCd3OGUlDp0whqzKmT1afo3tzA4HgH+ix2czPRb/LkaDu3CQm9EGECcHbIhvTe+jSf2GK0nzgaKoJfDaat6xf+00uz3s'
    'oV8y5kNy0QPAl1I3d4/eFqjFcBALHImlvwCE+YgQIXS6M9+Wvy12wUZl7moN6C3hdTe32jB4l9PFgsBgQQFATpfEGlXujSzCevt428+Fbo13h1NczqETxhD3'
    '/7hCwgHCfKq5z1v5+/1XeV45B039n9glQvTlJko1vaf+42vxXl90ZWyMPnL60vnODrJgRumxn/P8c+arQQj4Ujz/cjVXiwWOxHvLAMT/99SExbYW8Z0MJpSk'
    'EdMj14Hlj8PrbgbbPOVdTq8UBAarCwDSVRRrVJm1JV/P24W+ZC6UEO8OkVd66c8PNbtVVRdXkN9bYK5dhMM/XM6mGxhdH/zF3DFm60WIQwWohxtRrbGswWfn'
    'DW4th9aZQVREnRdhVxnndEvpXTPbuUf7PIyGYRvjNxnyNSDz09LyiYNObCFAcsSt1k8cibXsEuG5xUycExcNQh9vQd0Mpi7yzqdX8izZahSAgVEsoz731+A2'
    'f3l12/VXumgqYjv3bVlq32f3n7Z47qJo+7yPO4XyPbBnPZ301GtwR8Dm/BBkMVWDsP0HU91qNIUcXdWuXKzxReZvfwKjF8BgrikMnQAAAABJRU5ErkJggg=='
)

LETTERS = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG0AAJ8ufAARb0QAgCwAAIAWAAAfRXwAAFUAAD/x/gABDKoANZTAAEs'
    'QkIAo774AjWx4AIn0sgBART7BHxDCAMH1fkCAP8QBADV4gQ4AlEDw+v7OVcb56ncEiYAAAAASUVORK5CYII='
)

LETTERS_V10 = (
    'iVBORw0KGgoAAAANSUhEUgAAADkAAAA5AQAAAACkY74oAAACDElEQVR42gEBAv79AAHjM482lMAAAH2pVLzYJt8AAsi3u0TjBvIAAgDhhDM+RgAAAEXKPYEV'
    '6tEAAjgOC9w2Kw4AAQFUAAAAAOvAA//6MVzgaXcBAeTPm/Kfq+8HAFsGHicNwz0AA+MSlBbC7cR6ACecc/PGbBEAAwn4pOf9pTtWABcfCepOtqIAAwoRQOtR'
    'lQ+9AGIH+Rh7UsIAAaQEMYbJI714Axki6CxSEhIQAbHA+kS+8ua7At4K+FIJ2CgAAzFW4jQNEZQAAN5xMrxSJKUAAXE7Fqz2MjczAAb7Trlve/EAAgvaLVcm'
    'QGwABDkPdh/vbeoAAHB5rUHv0QUABAfKbK8MlHALAwot+9MY5dwXAoL2vUhKVSMAA90BI3OVM1RABDt07Bgvq8G+Avo0nuhW6w+AAzFOCLtl49PIABz0bOQg'
    '87kAAUIapCSVW2IKACG4rzjr1OQABGb2a1CsyMUAANzy6zATjckAATataQLcCxgzBGrS0MRGed70Ak7EqzB6xpoAAPxBzppIHGIAA/Vgt+atsfm7AeXm/FFv'
    'DbA8AhngY932SKkAAFkB9SZBT8UAAAf1pqP+6BgABPW3SlHhIu0AAP9rht3xtnIAAQEWL88pDwopA32FdRP7+R6HAEVOakDDSACAAUXXmDQlBW0BAUU9LtEf'
    'OcFmBDgjOgYU/vCAAoQMUlrSNTIA0N7JMvzNcusAAAAASUVORK5CYII='
)

LETTERS_V30 = (
    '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'
    'RU5ErkJggg=='
)

PERCENT_SIGNS = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAE0AAB9tfABRRC7AgAYAAIAsAACOODgAAFUAAL+S/gCDrwYAHr2qAME'
    '9dQADjPAAKHLYAD/G5AAAbkoAX0jOABF7WABRRYNAgDwMAQ4iA0AAWYoDH4YQj+OhxIAAAAASUVORK5CYII='
)

DAMAGED_LETTERS = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAHUAAB99fABRRizAEX1EAIAsAACOOjgAAFUAAL+C/gCEfLgAvoZ4ABl'
    'yNgAD6IgAHhIyAPD2i4CAvqQAX0AWwMHFKoEABUzBADeBgB9IiAAAQiQwWAaYPiHxbMAAAAASUVORK5CYII='
)

BYTES = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAEEAAN9Jb4ARcUQAgDQAAIAGAACOCjgAAFUAAD/z/gAvAPgAhtHGALF'
    'PxAE4mkHAS0L6AD/CbAAATToBHwNKAMHNxkCABjoAgBH6AQ4IvkBAem+bXIWizNpJbMAAAAASUVORK5CYII='
)

WORD = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAEUAAR8IFMARd0QAgCIAAIAaAACOODgAAFUAAD/t/gE0oT5AhU5MAEF'
    'axADCekVAi74OALGKRAAAZ8gAH0V6AFFCNMEAG8sAyPyIwQ4C1gBAdfogKAWgDW6LU4AAAAASUVORK5CYII='
)

LONG = (
    'iVBORw0KGgoAAAANSUhEUgAAAC0AAAAtAQAAAAASYd83AAABRklEQVR42gE7AcT+AQHrchNDTAB9xiHrbfAARSz6i60QBAAnxcmaAAQAx+3b6gsEOPwGURFz'
    'AQFUAAD/rAT+I+UlS/gAQeFQBdQYAf/rs924JgIab5sMm+gDwqWN9yEuACX70um24AHa0/Xbrr0BvMkqWbjYAqYASwwRUALLBZVHRfAA+zX5rHggAoo0SRkP'
    '2ANw/Kr6ZNADl7sN4QacAuf+xytHAAIu/h7LzvgDxYe75RzxASAHCT/B2AA2CMUMzAgAvLcdUQl4AE8cossO2AF95iKxQAoEIovyPs8GAq2/+LIPiAJahi0G'
    'DbAD3Sr3DOz9ApbDXQtTuAH03dzBwNIDDF0mGEn1AyIDRLX3vAPNyAWo91EBAbmbFQvbAH0x1ypnCAMH0u4QIuwCAP9FpibwAgAnNbHLOAQ4K+AQ81gAASld'
    'CdLYAZuEWmC8gFoAAAAASUVORK5CYII='
)

KANJI_V10 = (
    'iVBORw0KGgoAAAANSUhEUgAAADkAAAA5AQAAAACkY74oAAACDElEQVR42gEBAv79AwFUviYzDJqgBHzy4QOf+x8ABMgAUw1AVfIABABe+S9vMusAAgA22HUN'
    '1AAABDgwBg1+Fw4AAQFUAAAAAOvAAv7u/Mfpd7+AAMUWHAEbGAwAAWNCS84wXxAjADTPuUa7GlAAADvNNO+xqRUAAXERGoz810XAAWZSfWYOA+buAjZ3UyrR'
    'LWUAAj5Vj1skAwMAAubuoVsdJDMAAxcuyDQb7jyCBCUtFgoNrSYAA+UrxdQM0vRyA5hFNI8vF/ocAjGnw0kEq1QAARQOZ8G04QqXAgZ4CF0Y3QOAAQHszcO2'
    'LtBPA3v5RjC/3jAPABBJPQDbQwQAA2/WNiV9vvrIAu4xgPgllOEAAdc/jvjUmmsLARBWO6D2B8T+ADYow+MPvDcAAAWH7DM64Z4AA0AN06PcCSEbATG2Ph1w'
    'EdzhAkJFIuxWEMsAAtnirfoVPCMAA9DmV27gJO0WAJWW+ftXB4AAAQ5TIvsrErqLAIQG9GR057gAAfJXeCwEwrcWAxhpCZYLD6chA7rwjpK/L/77AqozD1E1'
    'LesABBqcTyi7TiDrAFmz/GITBNAAAQfdfT7wHLKjAP0FMwAy/wAAAf8Ndhqbc8gOAAGz1FQa31YAA30kmUMuKdlHAUX/5xUFvAR7AyM5H5vflwYHAgCz8PiZ'
    'rUQAAjjGl9v/STQAA8MI+pqA3vliHjy865vHRGkAAAAASUVORK5CYII='
)

ECI_26 = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAFMAAB9tfADBwhWAgCoAAIAuAACOLDgAAFUAAL+M/gA0SuwAwoIZQIC'
    'hLgBAyk8ACCa0ALfzBgBAbinAH1G4AFF/NcCAE3gAUX39AI4oQAAAcQg4AAZ4SCzWWIAAAAASUVORK5CYII='
)

ECI_899 = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAGsAAJ80fAEyAggAgAgAAIAAAACONDgAAFUAAL+U/gC2bMQAK/j+AAF'
    '+hABms83AAySAALzybgCAviwAH0YIABFvQACAOc4AUXbCAI4ZvgAAdNQQFMa5Ez5HJEAAAAASUVORK5CYII='
)

ECI_16384 = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAGUAAJ8+fAAReUQAgAQAAIAYAAAff3wAAFUAAL+8/gDTZjsAOte2APD'
    'LQgC+2D4AOll2AH/NfwCAv1IAH2jGAMHbDQEADYSBABPOwI4fMgBAbHG0QIc7aBoIjIAAAAASUVORK5CYII='
)

SERIES_1 = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAH8AAF9GFsCyPAgAgBIAAIASAACOMDgAAFUAAD/F/gDTQDEAt4e4AB4'
    '5CABnw4LACUDiAD/HeACAvn4AX0zuAMHIi4ARQMoAgAQUAQ4VM8AAd4o45AXXdPpoPMAAAAASUVORK5CYII='
)

SERIES_2 = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG0AAJ82fAARc0QAgAYAAIAmAACODDgAAFUAAL+4/gAzBl4AzTzdgQr'
    '4sgD8GIEA+MZ6wLz9FgEAiEhAH2SCABF3NACAF/oAEUE+AI4rFAAAd4IaNobnlrsX6MAAAAASUVORK5CYII='
)

PRODUCT = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAGUAAB9HfAARc0QAgBAAAIAUAAAfd3wAAFUAAL+G/gAoRkoAyMv6gDU'
    'W9AC3ydIAgrv0AH/SicBAfqdAX3gEwMHBA4EALsgAgCy8AF96kkBAZHG+pcZ52tJwVoAAAAASUVORK5CYII='
)

PRODUCT_BYTES = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAGsAAJ8+fAARSUQAgDwAAIAoAACOOjgAAFUAAD/z/gB5AOxA+z+pACM'
    'LvACNwKQA+z+ogD/OxgBAWEWBHxNBgMH7S4BRQUOAgBF2AI4ViABAc+omica0mlTP1AAAAAASUVORK5CYII='
)

INDUSTRY_37 = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAHUAAB99fABRRizAEX1EAIAsAACOOjgAAFUAAL+C/gCEfLgBHLoIAI7'
    '32gAEgKIAp7nyAH/PisAAVbgAX3//ABFNAAEAJYWAgCeEAF95fYBAScwv10cFbCr2x0AAAAASUVORK5CYII='
)

INDUSTRY_05 = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAHUAAB99fABRRizAEX1EAIAsAACOOjgAAFUAAL+C/gCEfLgAMoK+AEx'
    'GBcCZRkoAwJSuAPZqQIAATbgA30D2gBFFAACAJboAEUo8AQ4/WgBAWfwaIoak6SFAG0AAAAASUVORK5CYII='
)

INDUSTRY_A = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAHUAAB99fABRRizAEX1EAIAsAACOOjgAAFUAAL+C/gCEfLgAFsq+AGg'
    '6dcBL/NmAqIHyAOX6QIAATbgA30D2gMHBJoCAHboAgA+AANb4NMBAWfw1r8dCe3Dpd4AAAAASUVORK5CYII='
)

UNKNOWN = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAHUAAB99fABRRizAEX1EAIAsAACOOjgAAFUAAL+C/gCEfLgAO4KqAPd'
    '+SAAjuIgADUIiAPl+kYEAhbzAnwmUAMH1O4EAJX2AgCe+AI4+pgBAWcg4tsd5RQLLbwAAAAASUVORK5CYII='
)

UNKNOWN_AFTER_TEXT = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAHUAAB99fABRRizAEX1EAIAsAACOOjgAAFUAAL+C/gCEfLgAKoKwAGN'
    '/NcECquuAdyNDwH/PQQCAvtgA30C+gMHxVoCAHbIAgCdSAI4+rgAAWjg4Z4d2laCwnkAAAAASUVORK5CYII='
)


def modules(code: str) -> Image:
    return PIL.Image.open(io.BytesIO(base64.b64decode(code))).convert('L')


def png(code: str) -> bytes:
    stream = io.BytesIO()
    plain(code).save(stream, 'PNG')
    return stream.getvalue()


def drawn(code: str, scale: int, margin: int = 4) -> Image:
    return _enlarged(ImageOps.expand(modules(code), margin, WHITE), scale)


def _enlarged(image: Image, scale: int) -> Image:
    return image.resize((image.width * scale, image.height * scale), Resampling.NEAREST)


def _transformed(
    image: Image,
    across: tuple[float, float, float],
    down: tuple[float, float, float],
    depth: tuple[float, float],
) -> Image:
    width, height = image.size
    a, b, c = across
    d, e, f = down
    g, h = depth
    plane = a, b * width / height, c * width, d * height / width, e, f * height, g / width, h / height
    return image.transform(image.size, Transform.PERSPECTIVE, plane, Resampling.BICUBIC, fillcolor=WHITE)


def _noise(size: tuple[int, int], deviation: float) -> Image:
    rng = random.Random(1)
    count = size[0] * size[1]
    return PIL.Image.frombytes('L', size, bytes(
        min(255, max(0, round(rng.gauss(128, deviation)))) for _ in range(count)
    ))


def noise(side: int) -> Image:
    return _noise((side, side), 90)


def plain(code: str) -> Image:
    return drawn(code, 3)


def resized(code: str) -> Image:
    image = drawn(code, 8)
    side = round(image.width * 0.43)
    return image.resize((side, side), Resampling.BICUBIC)


def enlarged_unevenly(code: str) -> Image:
    image = drawn(code, 1)
    side = round(image.width * 1.74)
    return image.resize((side, side), Resampling.NEAREST)


def blurred_by_half_a_module_and_compressed(code: str) -> Image:
    stream = io.BytesIO()
    image = drawn(code, 3).filter(ImageFilter.GaussianBlur(1.5))
    with_shades_between(image, 30, 230).save(stream, 'JPEG', quality=40)
    return PIL.Image.open(stream)


def blurred_and_cut_by_half_a_module(code: str) -> Image:
    image = drawn(code, 4, 0).filter(ImageFilter.GaussianBlur(2))
    return image.crop((2, 2, image.width - 2, image.height - 2))


def turned_a_little(code: str) -> Image:
    return drawn(code, 5).rotate(7, Resampling.BICUBIC, expand=True, fillcolor=WHITE)


def turned_by_any_angle(code: str) -> Image:
    return drawn(code, 5).rotate(143, Resampling.BICUBIC, expand=True, fillcolor=WHITE)


def inverted(code: str) -> Image:
    return ImageOps.invert(drawn(code, 3))


def inverted_without_a_margin(code: str) -> Image:
    return ImageOps.invert(drawn(code, 3, 0))


def without_a_margin_on_a_black_page(code: str, scale: int) -> Image:
    return ImageOps.expand(drawn(code, scale, 0), 32, BLACK)


def mirrored(code: str) -> Image:
    return ImageOps.mirror(drawn(code, 3))


def transparent(code: str) -> Image:
    return clear_except(ImageOps.invert(drawn(code, 4)), BLACK)


def clear_except(mask: Image, shade: int) -> Image:
    image = PIL.Image.new('RGBA', mask.size, (0, 0, 0, 0))
    image.paste((shade, shade, shade, 255), (0, 0), mask)
    return image


def with_a_clear_margin(code: str) -> Image:
    scale, margin = 3, 4
    image = drawn(code, scale, margin).convert('RGBA')
    image.putalpha(0)
    image.paste(drawn(code, scale, 1).convert('RGBA'), ((margin - 1) * scale, (margin - 1) * scale))
    return image


def on_a_background(image: Image, shade: int) -> Image:
    background = PIL.Image.new('RGBA', image.size, (shade, shade, shade, 255))
    background.alpha_composite(image)
    return background.convert('L')


def with_an_alpha_channel_that_was_never_set(code: str) -> Image:
    image = drawn(code, 4).convert('RGBA')
    image.putalpha(0)
    return image


def almost_clear(code: str, alpha: int) -> Image:
    image = with_shades(drawn(code, 4), 110, 150).convert('RGBA')
    image.putalpha(alpha)
    return image


def hidden_in_the_clear_part(code: str) -> Image:
    image = drawn(code, 4).convert('RGBA')
    image.putalpha(PIL.Image.linear_gradient('L').resize(image.size).point([0] * 230 + [255] * 26))
    return image


def on_dark_grey_paper_turned_by_45_degrees_on_white(code: str) -> Image:
    paper = with_shades(drawn(code, 8, 0), 0, 110)
    return paper.rotate(45, Resampling.BICUBIC, expand=True, fillcolor=WHITE)


def with_shades(image: Image, dark: int, light: int) -> Image:
    return image.point([dark] * 128 + [light] * 128)


def _finder_corners(size: int) -> list[tuple[int, int]]:
    return [(0, 0), (size - 7, 0), (0, size - 7)]


def with_small_dots_for_modules(code: str) -> Image:
    scale, margin, gap = 4, 4, 0.7
    grid = modules(code)
    image = PIL.Image.new('L', ((grid.width + 2 * margin) * scale, (grid.width + 2 * margin) * scale), WHITE)
    pen = ImageDraw.Draw(image)
    for y in range(grid.height):
        for x in range(grid.width):
            if grid.getpixel((x, y)):
                continue
            left, top = (x + margin) * scale, (y + margin) * scale
            if any(a <= x < a + 7 and b <= y < b + 7 for a, b in _finder_corners(grid.width)):
                pen.rectangle((left, top, left + scale - 1, top + scale - 1), fill=BLACK)
            else:
                pen.ellipse((left + gap, top + gap, left + scale - 1 - gap, top + scale - 1 - gap), fill=BLACK)
    return image


def with_red_squares_in_the_finders(code: str) -> Image:
    scale, margin = 6, 4
    image = drawn(code, scale, margin).convert('RGB')
    pen = ImageDraw.Draw(image)
    for x, y in _finder_corners(modules(code).width):
        left, top = (x + 2 + margin) * scale, (y + 2 + margin) * scale
        pen.rectangle((left, top, left + 3 * scale - 1, top + 3 * scale - 1), fill=(230, 60, 50))
    return image


def with_gaps_between_the_modules(code: str, scale: int) -> Image:
    image = drawn(code, scale)
    pen = ImageDraw.Draw(image)
    for end in range(scale - 1, image.width, scale):
        pen.line((end, 0, end, image.height), WHITE)
        pen.line((0, end, image.width, end), WHITE)
    return image


def with_gaps_between_the_rows(code: str) -> Image:
    scale = 12
    image = drawn(code, scale)
    pen = ImageDraw.Draw(image)
    for bottom in range(scale, image.height, scale):
        pen.rectangle((0, bottom - 2, image.width, bottom - 1), fill=WHITE)
    return image


def with_covered_timing_patterns(code: str) -> Image:
    scale, margin = 4, 4
    image = drawn(code, scale, margin)
    first, last = (margin + 8) * scale, (margin + modules(code).width - 8) * scale - 1
    near, far = (margin + 6) * scale, (margin + 7) * scale - 1
    pen = ImageDraw.Draw(image)
    pen.rectangle((first, near, last, far), fill=WHITE)
    pen.rectangle((near, first, far, last), fill=WHITE)
    return image


def with_gaps_between_the_rows_on_a_page_of_text(code: str) -> Image:
    image = text_page(1300, 1600)
    image.paste(with_gaps_between_the_rows(code), (100, 260))
    return image


def text_page(width: int, height: int) -> Image:
    image = PIL.Image.new('L', (width, height), WHITE)
    pen = ImageDraw.Draw(image)
    font = ImageFont.load_default(16)
    words = 'Please scan the code below with your mobile device to keep your mailbox active '.split()
    for line, top in enumerate(range(10, height, 30)):
        pen.text((10, top), ' '.join(words[(line * 5 + k) % len(words)] for k in range(width // 40)), fill=BLACK, font=font)
    return image


def seen_from_the_side(code: str) -> Image:
    return _transformed(drawn(code, 6, 8), (1.0, 0.06, -0.04), (0.05, 1.0, -0.04), (0.1, -0.06))


def seen_from_a_short_distance(code: str) -> Image:
    return _transformed(drawn(code, 6), (0.89, -0.26, 0.055), (0.0, 0.63, 0.055), (0.0, -0.52))


def photographed(code: str) -> Image:
    image = seen_from_the_side(code).rotate(-9, Resampling.BICUBIC, expand=True, fillcolor=WHITE)
    light = PIL.Image.linear_gradient('L').resize(image.size).point([110 + v * 145 // 255 for v in range(256)])
    image = ImageChops.multiply(with_shades_between(image, 30, 230), light)
    image = image.filter(ImageFilter.GaussianBlur(1))
    return ImageChops.add(image, _noise(image.size, 14), 1, -128)


def with_shades_between(image: Image, dark: int, light: int) -> Image:
    return image.point([dark + v * (light - dark) // 255 for v in range(256)])


def in_coarse_noise(code: str) -> Image:
    grain = 5
    image = with_shades(drawn(code, 24), 30, 110)
    side = image.width // grain + 1
    blobs = _noise((side, side), 26).resize((side * grain, side * grain), Resampling.BICUBIC)
    return ImageChops.add(image, blobs.crop((0, 0, *image.size)), 1, -128)


def printed_with_dots(code: str) -> Image:
    image = drawn(code, 12)
    dot = PIL.Image.new('L', (6, 6), WHITE)
    ImageDraw.Draw(dot).ellipse((0, 0, 5, 5), fill=BLACK)
    count = image.width // dot.width
    return ImageChops.lighter(image, sheet([dot] * count ** 2, count))


def with_streaks(code: str) -> Image:
    image = drawn(code, 6)
    side = image.width
    pen = ImageDraw.Draw(image)
    pen.line((0, side * 0.21, side, side * 0.21), fill=BLACK, width=2)
    pen.line((side * 0.62, 0, side * 0.62, side), fill=WHITE, width=3)
    pen.line((side * 0.1, side * 0.9, side * 0.8, side * 0.3), fill=BLACK, width=2)
    return image


def with_smudged_finders(code: str) -> Image:
    scale, margin = 6, 4
    image = drawn(code, scale, margin)
    pen = ImageDraw.Draw(image)
    for (x, y), column, row, fill in zip(_finder_corners(modules(code).width), (1.5, 3.6, 5.5), (4.0, 1.4, 5.0), (BLACK, WHITE, BLACK)):
        left, top, radius = (x + margin + column) * scale, (y + margin + row) * scale, 0.7 * scale
        pen.ellipse((left - radius, top - radius, left + radius, top + radius), fill=fill)
    return image


def with_boxes(code: str, scale: int, shade: int, *boxes: tuple[int, int, int, int]) -> Image:
    image = drawn(code, scale, 1)
    for box in boxes:
        image.paste(shade, box)
    return image


def with_damaged_codewords(code: str, count: int) -> Image:
    image = modules(code)
    box = image.width - 2 * count, 9, image.width, 13
    image.paste(ImageOps.invert(image.crop(box)), box)
    return _enlarged(ImageOps.expand(image, 4, WHITE), 3)


def with_its_bottom_right_corner_pulled(image: Image, pull: int) -> Image:
    width, height = image.size
    corners = 0, 0, 0, height, width + pull, height + pull, width, 0
    return image.transform(image.size, Transform.QUAD, corners, Resampling.BILINEAR, fillcolor=WHITE)


def with_speckles(code: str) -> Image:
    rng = random.Random(1)
    image = drawn(code, 5)
    for _ in range(image.width * image.height // 50):
        place = rng.randrange(image.width), rng.randrange(image.height)
        image.putpixel(place, BLACK if image.getpixel(place) else WHITE)
    return image


def slanted(code: str) -> Image:
    return _transformed(drawn(code, 6, 20), (1.0, 0.35, -0.175), (0.35, 1.0, -0.175), (0.0, 0.0))


def slanted_the_other_way(code: str) -> Image:
    return _transformed(drawn(code, 6, 20), (1.0, -0.35, 0.175), (-0.35, 1.0, 0.175), (0.0, 0.0))


def slanted_so_that_two_sides_meet_at_138_degrees(code: str) -> Image:
    return _transformed(drawn(code, 6, 20), (1.0, 0.45, -0.225), (0.45, 1.0, -0.225), (0.0, 0.0))


def slanted_along_one_axis(code: str) -> Image:
    return _transformed(drawn(code, 6, 20), (1.126, 0.877, -0.5015), (0.0, 1.3, -0.15), (0.0, 0.0))


def in_shade_two_modules_away_from_a_bright_light(code: str) -> Image:
    scale, margin, light = 4, 4, 50
    image = with_shades(drawn(code, scale, margin), 30, light)
    page = PIL.Image.new('L', (image.width * 3, image.height * 3), light)
    page.paste(image, (image.width, image.height))
    edge = image.width * 2 - (margin - 2) * scale
    ImageDraw.Draw(page).rectangle((edge, 0, page.width, page.height), fill=WHITE)
    return page.filter(ImageFilter.GaussianBlur(1))


def in_a_dim_box_on_a_large_white_page(code: str) -> Image:
    page = PIL.Image.new('L', (2400, 2400), WHITE)
    page.paste(with_shades(drawn(code, 3), 40, 160), (1000, 1000))
    return page


def side_by_side(*images: Image) -> Image:
    gap = 20
    sheet = PIL.Image.new('L', (sum(image.width + gap for image in images), max(image.height for image in images)), WHITE)
    left = 0
    for image in images:
        sheet.paste(image, (left, 0))
        left += image.width + gap
    return sheet


def crossed_out(code: str, scale: int = 4) -> Image:
    image = drawn(code, scale)
    side = image.width
    ImageDraw.Draw(image).line((side * 0.42, side * 0.42, side * 0.9, side * 0.9), fill=BLACK, width=side // 5)
    return image


def sheet(images: list[Image], columns: int) -> Image:
    side = max(max(image.size) for image in images)
    page = PIL.Image.new('L', (columns * side, math.ceil(len(images) / columns) * side), WHITE)
    for k, image in enumerate(images):
        page.paste(image, (k % columns * side, k // columns * side))
    return page


def among(image: Image, others: Image, columns: int, rows: int, place: int) -> Image:
    images = [others] * (columns * rows)
    images[place] = image
    return sheet(images, columns)


def squeezed_as_by_a_fax(image: Image) -> Image:
    return image.resize((image.width, image.height * 98 // 204), Resampling.BOX)


def blurred(code: str) -> Image:
    return drawn(code, 6).filter(ImageFilter.GaussianBlur(3))


def wall_of_finders(code: str, columns: int, rows: int) -> Image:
    scale, pitch = 3, 30
    finder = _enlarged(modules(code).crop((0, 0, 7, 7)), scale)
    sheet = PIL.Image.new('L', (columns * pitch + 12, rows * pitch + 12), WHITE)
    for row in range(rows):
        for column in range(columns):
            sheet.paste(finder, (column * pitch + 9, row * pitch + 9))
    return sheet


def dotted(side: int) -> Image:
    dot = PIL.Image.new('L', (4, 4), WHITE)
    dot.paste(BLACK, (0, 0, 2, 2))
    return sheet([dot] * (side // 4) ** 2, side // 4)


def busy_scene(width: int, height: int) -> Image:
    image = PIL.Image.effect_mandelbrot((width, height), (-2, -1.2, 1, 1.2), 100)
    image = ImageChops.multiply(image, PIL.Image.linear_gradient('L').resize((width, height)))
    return ImageChops.add(image.filter(ImageFilter.GaussianBlur(1)), _noise((width, height), 12), 1, -128)
