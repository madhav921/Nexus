import json,sys,base64,zlib
from nexus.evaluation import iot23
if __name__=='__main__':
    r=iot23.run('test',4); print(iot23.render_summary(r))
    print('B64'+base64.b64encode(zlib.compress(json.dumps(r).encode(),9)).decode())
